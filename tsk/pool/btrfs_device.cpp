/*
 * The Sleuth Kit
 *
 * This software is distributed under the Common Public License 1.0
 */
#include "btrfs_device.hpp"

BtrfsDevice::BtrfsDevice(uint64_t id, std::string guid, TSK_IMG_INFO *img, uint64_t offset, bool available)
        : id(id), guid(guid), image(img), offset(offset), available(available) {
}

BtrfsDevice::~BtrfsDevice() {
}

void BtrfsDevice::setAvailable(bool av) {
    available = av;
}

void BtrfsDevice::setImage(TSK_IMG_INFO* img) {
    image = img;
}
