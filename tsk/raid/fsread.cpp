/*
 * The Sleuth Kit - RAID reader contract (tsk/raid)
 *
 * fsread.cpp: a Source as a TSK image, and a file's data read through read_partial.
 *
 * source_as_img: the StrictPartialView rule of the evaluation harness's file reader. Every read
 * TSK's file-system code makes is clipped to the image size (n = min(n, size - pos), as StrictPartialView.read)
 * and served by Source::read_partial; if it carries any Gap the read fails (-1, TSK_ERR_IMG_READ)
 * and (pos, n, first reason) is appended to metadata_failures.
 *
 * TSK's image layer normally reads through a 64 KiB sector-aligned cache (tsk_img_read_legacy)
 * and rounds uncached lengths up to the sector size. Either would make TSK touch bytes the
 * file-system code never asked for -- one bad sector next to a perfectly readable superblock
 * would then become a metadata failure Dissect never has (the same reason the Python shims use
 * OffsetFile instead of an AlignedStream). source_as_img therefore replaces the image's
 * cache_read with an exact pass-through: the Source sees exactly the reads TSK's fs code makes.
 *
 * read_file_runs mirrors the harness file reader's _read_md loop: for each run, stop when
 * file_off >= length; take = min(run_len * bs, length - file_off); a run with a location is read in
 * READ_CHUNK (8 MiB) pieces at addr * bs + done through read_partial and spliced in at file
 * offsets; a run without one leaves zeros. file_off is TSK's run->offset * bs.
 *
 * Run kinds:
 *   TSK_FS_ATTR_RUN_FLAG_SPARSE -> zeros, not a gap (Dissect's dataruns() block None: holes,
 *       uninitialized extents, the implicit tail past the last extent).
 *   TSK_FS_ATTR_RUN_FLAG_FILLER -> on ext2/3/4 a FILLER run is what tsk_fs_attr_add_run inserts
 *       for a hole BETWEEN two extents (ext2fs.cpp makes no explicit sparse run there), i.e.
 *       exactly what Dissect's dataruns() yields as a "sparse gap" (None, n): zeros, not a gap.
 *       On every other file system a FILLER run is a run whose location TSK does not know
 *       (e.g. NTFS non-base attribute-list runs): a Gap "TSK filler run (unknown location)".
 * Known divergence kept (TSK's reading is the on-disk truth): Dissect's ext4 dataruns() places an
 * uninitialized extent at its running offset without first accounting for a hole before it;
 * TSK places every extent at ee_block. The two differ only for a file with a hole immediately
 * before an uninitialized extent.
 */
#include "fsread.hpp"

#include "tsk/img/tsk_img_i.h"
#include "tsk/fs/tsk_fs_i.h"
#include "tsk/fs/tsk_ext2fs.h" /* ext4 backup-copy log: EXT2FS_INFO::bak_log */

#include <cstring>
#include <memory>
#include <stdexcept>

namespace tsk_raid {

namespace {

const size_t READ_CHUNK = 8 * 1024 * 1024; /* READ_CHUNK of the harness's file reader */

struct RaidImg {
    IMG_INFO iif; /* must be first: TSK casts TSK_IMG_INFO* <-> IMG_INFO* <-> RaidImg* */
    SourcePtr src;
    Json *metadata_failures;
};

ssize_t raid_img_read(TSK_IMG_INFO *img, TSK_OFF_T off, char *buf, size_t len) {
    RaidImg *ri = reinterpret_cast<RaidImg *>(img);
    if (off < 0 || static_cast<uint64_t>(off) >= ri->src->size())
        return 0;
    size_t n = static_cast<size_t>(std::min<uint64_t>(len, ri->src->size() - static_cast<uint64_t>(off)));
    if (n == 0)
        return 0;
    std::string reason;
    try {
        PartialRead pr = ri->src->read_partial(static_cast<uint64_t>(off), n);
        if (pr.failures.empty()) {
            std::memcpy(buf, pr.data.data(), n);
            return static_cast<ssize_t>(n);
        }
        reason = pr.failures[0].reason;
    } catch (const std::exception &e) {
        reason = std::string("read_partial raised: ") + e.what();
    }
    if (ri->metadata_failures) {
        Json f = Json::array();
        f.push_back(static_cast<uint64_t>(off));
        f.push_back(static_cast<uint64_t>(n));
        f.push_back(reason);
        ri->metadata_failures->push_back(std::move(f));
    }
    tsk_error_reset();
    tsk_error_set_errno(TSK_ERR_IMG_READ);
    tsk_error_set_errstr("metadata read [%" PRIdOFF ":%" PRIdOFF ") unrecoverable: %s", off,
                         off + static_cast<TSK_OFF_T>(n), reason.c_str());
    return -1;
}

/* exact pass-through in place of tsk_img_read_legacy (see the file comment) */
ssize_t raid_img_exact_read(TSK_IMG_INFO *img, TSK_OFF_T off, char *buf, size_t len) {
    return reinterpret_cast<IMG_INFO *>(img)->read(img, off, buf, len);
}

void raid_img_close(TSK_IMG_INFO *img) { delete reinterpret_cast<RaidImg *>(img); }

void raid_img_stat(TSK_IMG_INFO *img, FILE *f) {
    RaidImg *ri = reinterpret_cast<RaidImg *>(img);
    tsk_fprintf(f, "IMAGE FILE INFORMATION\n--------------------------------------------\n");
    tsk_fprintf(f, "Image Type: tsk/raid Source (%s)\n", ri->src->describe().c_str());
    tsk_fprintf(f, "Size in bytes: %" PRIdOFF "\n", img->size);
}

std::string tsk_err() {
    const char *e = tsk_error_get();
    return e ? std::string(e) : std::string("unknown TSK error");
}

struct ImgCloser {
    void operator()(TSK_IMG_INFO *p) const {
        if (p)
            tsk_img_close(p);
    }
};
struct FsCloser {
    void operator()(TSK_FS_INFO *p) const {
        if (p)
            tsk_fs_close(p);
    }
};
struct FileCloser {
    void operator()(TSK_FS_FILE *p) const {
        if (p)
            tsk_fs_file_close(p);
    }
};

/* ext4 backup metadata: the verified backup superblock / group-descriptor copies TSK's ext2fs used in
 * place of an unreadable primary (EXT2FS_INFO::bak_log, one JSON line per copy) -> stats["ext4_backup_used"], the key
 * the Dissect shims add from ExtFS.backup_used. No copy used (or not ext): no key, the sidecar is unchanged. */
void note_ext4_backup_used(const TSK_FS_INFO *fs, FileResult &r) {
    if (!fs || !TSK_FS_TYPE_ISEXT(fs->ftype))
        return;
    const EXT2FS_INFO *e = reinterpret_cast<const EXT2FS_INFO *>(fs);
    if (!e->bak_log || !*e->bak_log)
        return;
    Json used = Json::array();
    const std::string s(e->bak_log);
    size_t p = 0;
    while (p < s.size()) {
        size_t q = s.find('\n', p);
        if (q == std::string::npos)
            q = s.size();
        if (q > p)
            used.push_back(Json::parse(s.substr(p, q - p)));
        p = q + 1;
    }
    r.stats["ext4_backup_used"] = used;
}

} // namespace

TSK_IMG_INFO *source_as_img(SourcePtr src, Json *metadata_failures) {
    if (!src)
        throw std::invalid_argument("source_as_img: null source");
    RaidImg *ri = new RaidImg();
    ri->src = std::move(src);
    ri->metadata_failures = metadata_failures;
    TSK_IMG_INFO *img = tsk_img_open_external(ri, static_cast<TSK_OFF_T>(ri->src->size()), 512, raid_img_read,
                                              raid_img_close, raid_img_stat);
    if (!img) {
        delete ri;
        throw std::runtime_error("tsk_img_open_external: " + tsk_err());
    }
    reinterpret_cast<IMG_INFO *>(img)->cache_read = raid_img_exact_read;
    return img;
}

void read_file_runs(SourcePtr vol, const std::string &path, uint64_t window, FileResult &r, TSK_FS_TYPE_ENUM fstype,
                    uint64_t fs_offset, const std::string &fs_label) {
    /* the label names the file system the caller expects: for an "ext*" label, autodetect is
     * restricted to the ext family, so TSK's probes of other file systems (FAT, NTFS, ISO9660,
     * ... at offsets ext never reads) cannot add metadata failures Dissect's ExtFS never has */
    if (fstype == TSK_FS_TYPE_DETECT && fs_label.compare(0, 3, "ext") == 0)
        fstype = TSK_FS_TYPE_EXT_DETECT;
    std::unique_ptr<TSK_IMG_INFO, ImgCloser> img(source_as_img(vol, &r.metadata_failures));
    /* TSK's own error text does not say which read failed; name the last strict metadata read
     * that hit a gap, worded as StrictPartialView's OSError ("metadata read [a:b) unrecoverable: ...") */
    auto fs_err = [&r]() {
        std::string e = tsk_err();
        const size_t n = r.metadata_failures.size();
        if (n) {
            const Json &m = r.metadata_failures[n - 1];
            const uint64_t off = m[0].as_uint(), len = m[1].as_uint();
            e += " (metadata read [" + std::to_string(off) + ":" + std::to_string(off + len) +
                 ") unrecoverable: " + m[2].as_string() + ")";
        }
        return e;
    };
    std::unique_ptr<TSK_FS_INFO, FsCloser> fs(tsk_fs_open_img(img.get(), static_cast<TSK_OFF_T>(fs_offset), fstype));
    if (!fs)
        throw std::runtime_error("tsk_fs_open_img (" + fs_label + "): " + fs_err());
    std::unique_ptr<TSK_FS_FILE, FileCloser> file(tsk_fs_file_open(fs.get(), nullptr, path.c_str()));
    if (!file)
        throw std::runtime_error("tsk_fs_file_open(" + path + "): " + fs_err());
    if (!file->meta)
        throw std::runtime_error("tsk_fs_file_open(" + path + "): no metadata");
    const TSK_FS_ATTR *attr = tsk_fs_file_attr_get(file.get());
    if (!attr)
        throw std::runtime_error("tsk_fs_file_attr_get(" + path + "): " + fs_err());

    uint64_t size = file->meta->size > 0 ? static_cast<uint64_t>(file->meta->size) : 0;
    uint64_t length = apply_window(r, size, window, fs_label + " inode size parsed from the evidence");
    r.pr.data.assign(static_cast<size_t>(length), 0);

    if (attr->flags & TSK_FS_ATTR_RES) {
        /* resident data (inline): metadata path, strict */
        if (length) {
            ssize_t got = tsk_fs_attr_read(attr, 0, reinterpret_cast<char *>(r.pr.data.data()),
                                           static_cast<size_t>(length), TSK_FS_FILE_READ_FLAG_NONE);
            if (got != static_cast<ssize_t>(length))
                throw std::runtime_error("tsk_fs_attr_read(" + path + ", resident): " + fs_err());
        }
        note_ext4_backup_used(fs.get(), r);
        return;
    }

    const uint64_t bs = fs->block_size;
    const bool ext = TSK_FS_TYPE_ISEXT(fs->ftype);
    for (const TSK_FS_ATTR_RUN *run = attr->nrd.run; run; run = run->next) {
        uint64_t file_off = static_cast<uint64_t>(run->offset) * bs;
        if (file_off >= length)
            break;
        uint64_t take = std::min<uint64_t>(static_cast<uint64_t>(run->len) * bs, length - file_off);
        if (run->flags & TSK_FS_ATTR_RUN_FLAG_SPARSE)
            continue; /* zeros, not a gap */
        if (run->flags & TSK_FS_ATTR_RUN_FLAG_FILLER) {
            if (!ext)
                r.pr.failures.push_back(Gap{file_off, take, "TSK filler run (unknown location)"});
            continue; /* ext: a hole between extents, zeros (see the file comment) */
        }
        uint64_t done = 0;
        while (done < take) {
            size_t n = static_cast<size_t>(std::min<uint64_t>(READ_CHUNK, take - done));
            uint64_t arr = fs_offset + static_cast<uint64_t>(run->addr) * bs + done;
            PartialRead res = vol->read_partial(arr, n);
            if (res.data.size() != n)
                throw std::runtime_error("read_partial returned " + std::to_string(res.data.size()) + " bytes for " +
                                         std::to_string(n));
            splice(r.pr, static_cast<size_t>(file_off + done), res, arr, file_off + done);
            done += n;
        }
    }
    note_ext4_backup_used(fs.get(), r);
}

} // namespace tsk_raid
