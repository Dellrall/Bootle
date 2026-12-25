/**
 * @file test_usb_monitor.c
 * @brief Uevent parser, live-medium helpers, live USB remove/re-insert tracking and the TUI drive refresh.
 */
#include "test_framework.h"
#include "usb_monitor.h"
#include "logger.h"
#include "tui/pane.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define UEV(s) (s), sizeof(s) - 1

static void test_parse_uevent(void) {
    TEST_START("test_parse_uevent");
    usb_uevent_t ev;
    static const char add[] = "add@/devices/pci0000:00/usb1/1-1/block/sdb/sdb1\0ACTION=add\0DEVPATH=/devices/x\0"
                              "SUBSYSTEM=block\0DEVNAME=sdb1\0DEVTYPE=partition\0SEQNUM=4211\0";
    ASSERT_TRUE(usb_monitor_parse_uevent(UEV(add), &ev), "Block add parses");
    ASSERT_INT_EQ(ev.action, USB_EVT_ADD, "Action add");
    ASSERT_STR_EQ(ev.devname, "sdb1", "DEVNAME");
    ASSERT_STR_EQ(ev.devtype, "partition", "DEVTYPE");
    ASSERT_STR_EQ(ev.subsystem, "block", "SUBSYSTEM");

    ASSERT_TRUE(usb_monitor_parse_uevent(UEV("remove@/x\0ACTION=remove\0SUBSYSTEM=block\0DEVNAME=sdb\0DEVTYPE=disk\0"), &ev) &&
                    ev.action == USB_EVT_REMOVE, "Block remove parses");
    ASSERT_TRUE(usb_monitor_parse_uevent(UEV("change@/x\0ACTION=change\0SUBSYSTEM=block\0DEVNAME=sr0\0"), &ev) &&
                    ev.action == USB_EVT_CHANGE, "Block change parses");
    /* Last value without its NUL. */
    ASSERT_TRUE(usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=nvme0n1p1"), &ev) &&
                    strcmp(ev.devname, "nvme0n1p1") == 0, "Missing final NUL still parses");

    ASSERT_TRUE(!usb_monitor_parse_uevent("", 0, &ev), "Empty buffer");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=usb\0DEVNAME=bus/usb/001/002\0"), &ev), "Not block");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=bind\0SUBSYSTEM=block\0DEVNAME=sdb\0"), &ev), "Other action");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=\0"), &ev), "Empty DEVNAME");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0"), &ev), "No DEVNAME");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=loop3\0"), &ev), "loop ignored");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=ram0\0"), &ev), "ram ignored");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=zram0\0"), &ev), "zram ignored");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=../sda\0"), &ev), "Path in DEVNAME");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNAME=..\0"), &ev), "Dot-dot DEVNAME");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=bl"), &ev), "Truncated value");
    ASSERT_TRUE(!usb_monitor_parse_uevent(UEV("ACTION=add\0SUBSYSTEM=block\0DEVNA"), &ev), "Truncated key");
    char big[200] = "ACTION=add\0SUBSYSTEM=block\0DEVNAME=";
    size_t off = 35;
    memset(big + off, 'a', 100);
    ASSERT_TRUE(!usb_monitor_parse_uevent(big, off + 100, &ev), "Oversized DEVNAME is rejected, not truncated");
    TEST_PASS("test_parse_uevent");
}

static void test_cmdline_toram(void) {
    TEST_START("test_cmdline_toram");
    ASSERT_TRUE(usb_monitor_cmdline_has_toram("boot=live components toram quiet\n"), "Token in the middle");
    ASSERT_TRUE(usb_monitor_cmdline_has_toram("toram"), "Only token");
    ASSERT_TRUE(usb_monitor_cmdline_has_toram("boot=live toram=filesystem.squashfs"), "toram=FILE");
    ASSERT_TRUE(!usb_monitor_cmdline_has_toram("boot=live notoram quiet"), "notoram");
    ASSERT_TRUE(!usb_monitor_cmdline_has_toram("boot=live toramdisk"), "toramdisk");
    ASSERT_TRUE(!usb_monitor_cmdline_has_toram(""), "Empty");
    ASSERT_TRUE(!usb_monitor_cmdline_has_toram(NULL), "NULL");
    TEST_PASS("test_cmdline_toram");
}

static void test_parse_live_mount(void) {
    TEST_START("test_parse_live_mount");
    char dev[64];
    const char *m = "sysfs /sys sysfs rw 0 0\n/dev/sdb1 /run/live/medium iso9660 ro,noatime 0 0\n"
                    "/dev/loop0 /run/live/rootfs/filesystem.squashfs squashfs ro 0 0\n";
    ASSERT_TRUE(usb_monitor_parse_live_mount(m, dev, sizeof(dev)), "Finds the medium");
    ASSERT_STR_EQ(dev, "/dev/sdb1", "Medium source");
    ASSERT_TRUE(!usb_monitor_parse_live_mount("/dev/sda1 / ext4 rw 0 0\n", dev, sizeof(dev)), "Not a live system");
    ASSERT_TRUE(!usb_monitor_parse_live_mount("/dev/sdb1 /run/live/medium2 vfat ro 0 0\n", dev, sizeof(dev)),
                "Other mount point with the same prefix");
    ASSERT_TRUE(!usb_monitor_parse_live_mount("tmpfs /run/live/medium tmpfs ro 0 0\n", dev, sizeof(dev)),
                "RAM copy (toram) is not a device");
    ASSERT_TRUE(!usb_monitor_parse_live_mount("/dev/shm /run/live/medium tmpfs ro 0 0\n", dev, sizeof(dev)),
                "live-boot names its toram tmpfs /dev/shm");
    ASSERT_TRUE(!usb_monitor_parse_live_mount("/dev/sdb1 /run/live/medium", dev, 5), "Source too long for dev_out");
    ASSERT_TRUE(usb_monitor_parse_live_mount("/dev/sr0 /run/live/medium iso9660 ro 0 0", dev, sizeof(dev)) &&
                    strcmp(dev, "/dev/sr0") == 0, "Last line without newline");
    TEST_PASS("test_parse_live_mount");
}

static void test_dev_matches_disk(void) {
    TEST_START("test_dev_matches_disk");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("sdb", "sdb"), "Whole disk");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("sdb1", "sdb"), "Partition");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("sdb10", "sdb"), "Partition 10");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("/dev/sdb2", "sdb"), "/dev/ prefix");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("sdba", "sdb"), "sdba is another disk");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("sda1", "sdb"), "Other disk");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("nvme0n1p1", "nvme0n1"), "NVMe partition");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("nvme0n10", "nvme0n1"), "nvme0n10 is another namespace");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("mmcblk0p1", "mmcblk0"), "MMC partition");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("mmcblk01", "mmcblk0"), "mmcblk01 is not a partition of mmcblk0");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("mmcblk0p", "mmcblk0"), "p without a number");
    ASSERT_TRUE(usb_monitor_dev_matches_disk("sr0", "sr0"), "CD");
    ASSERT_TRUE(!usb_monitor_dev_matches_disk("sr0", ""), "Unknown live disk matches nothing");
    TEST_PASS("test_dev_matches_disk");
}

static void test_live_remove_reinsert(void) {
    TEST_START("test_live_remove_reinsert");
    usb_monitor_t mon = {.fd = -1, .live_mode = LIVE_MEDIUM_BACKED, .live_disk = "sdb", .live_present = true};
    usb_uevent_t part = {USB_EVT_REMOVE, "block", "partition", "sdb1"}, disk = {USB_EVT_REMOVE, "block", "disk", "sdb"};
    usb_uevent_t other = {USB_EVT_ADD, "block", "disk", "sdc"};
    bool ch = false, rm = false, re = false;
    usb_monitor_apply_event(&mon, &other, &ch, &rm, &re);
    ASSERT_TRUE(ch && !rm && !re, "Another stick only changes the drive list");
    ch = false;
    usb_monitor_apply_event(&mon, &part, &ch, &rm, &re);
    ASSERT_TRUE(ch && rm && !mon.live_present, "Partition removal is the live USB leaving");
    rm = false;
    usb_monitor_apply_event(&mon, &disk, &ch, &rm, &re);
    ASSERT_TRUE(!rm, "The disk's own remove event does not fire twice");
    usb_uevent_t back = {USB_EVT_ADD, "block", "disk", "sdb"};
    usb_monitor_apply_event(&mon, &back, &ch, &rm, &re);
    ASSERT_TRUE(!re && !mon.live_present, "Backed: a re-plug does not clear the warning (squashfs stays dead)");

    mon.live_mode = LIVE_MEDIUM_TORAM;
    usb_monitor_apply_event(&mon, &back, &ch, &rm, &re);
    ASSERT_TRUE(re && mon.live_present, "toram: re-inserted under the same name");

    ch = false;
    ASSERT_INT_EQ(usb_monitor_poll(&mon, &ch, &rm, &re), 0, "Poll with no socket is a no-op");
    ASSERT_TRUE(!ch, "No socket: nothing changes");
    usb_monitor_close(&mon);
    TEST_PASS("test_live_remove_reinsert");
}

static void test_toram_relabel(void) {
    TEST_START("test_toram_relabel");
    char dir[] = "/tmp/bootle_relabel_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "Temp dir");
    char dev[128], link[128];
    snprintf(dev, sizeof(dev), "%s/sdc1", dir);
    snprintf(link, sizeof(link), "%s/BOOTLE_LIVE", dir);
    usb_monitor_t mon = {.fd = -1, .live_mode = LIVE_MEDIUM_TORAM, .live_disk = "sdb", .live_present = false};
    bool re = false;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && !re, "No label link yet");
    FILE *f = fopen(dev, "w");
    ASSERT_TRUE(f != NULL, "Fake partition");
    if (f) fclose(f);
    ASSERT_INT_EQ(symlink(dev, link), 0, "Label link");
    mon.live_mode = LIVE_MEDIUM_BACKED;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && !re, "Backed mode ignores the label");
    mon.live_mode = LIVE_MEDIUM_TORAM;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && !re, "No block add yet (mid-unplug): no re-insert");
    usb_uevent_t add = {USB_EVT_ADD, "block", "disk", "sdc"};
    bool ch = false, rm = false;
    usb_monitor_apply_event(&mon, &add, &ch, &rm, &re);
    ASSERT_TRUE(mon.relabel_pending && !re, "Add of another name arms the label check");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && re && mon.live_present, "toram: label found again");
    ASSERT_STR_EQ(mon.live_disk, "sdc", "Re-inserted under a new name");
    re = false;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && !re, "Already present: no repeat");
    unlink(link);
    unlink(dev);
    rmdir(dir);
    TEST_PASS("test_toram_relabel");
}

/* toram with a known ISO UUID: the original stick is found by UUID; a BOOTLE_LIVE label alone is another Bootle USB. */
static void test_toram_foreign_bootle_usb(void) {
    TEST_START("test_toram_foreign_bootle_usb");
    char dir[] = "/tmp/bootle_foreign_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "Temp dir");
    char dev[128], link[128], orig[128], uuid_link[160];
    snprintf(dev, sizeof(dev), "%s/sdb1", dir);
    snprintf(orig, sizeof(orig), "%s/sdc1", dir);
    snprintf(link, sizeof(link), "%s/BOOTLE_LIVE", dir);
    snprintf(uuid_link, sizeof(uuid_link), "%s/2026-01-01-00-00-00-00", dir);
    FILE *f = fopen(dev, "w");
    if (f) fclose(f);
    f = fopen(orig, "w");
    if (f) fclose(f);
    ASSERT_INT_EQ(symlink(dev, link), 0, "Label link of the other stick");
    usb_monitor_t mon = {.fd = -1, .live_mode = LIVE_MEDIUM_TORAM, .live_disk = "sdb", .ram_uuid = "2026-01-01-00-00-00-00"};
    usb_uevent_t add = {USB_EVT_ADD, "block", "disk", "sdb"};
    bool ch = false, rm = false, re = false;
    usb_monitor_apply_event(&mon, &add, &ch, &rm, &re);
    ASSERT_TRUE(!re && !mon.live_present && mon.relabel_pending, "Same name, UUID known: the name alone is no re-insert");
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && !re, "Label without our UUID: not the original");
    ASSERT_TRUE(mon.foreign_bootle_usb && strcmp(mon.foreign_disk, "sdb") == 0, "Other Bootle USB flagged with its disk");
    mon.foreign_bootle_usb = false;
    usb_monitor_check_relabel(&mon, dir, link, NULL, &re);
    ASSERT_TRUE(!mon.foreign_bootle_usb, "Reported once per stick");
    ASSERT_INT_EQ(symlink(orig, uuid_link), 0, "UUID link of the original");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, dir, link, NULL, &re) && re && mon.live_present, "Original found by UUID");
    ASSERT_STR_EQ(mon.live_disk, "sdc", "Original disk taken");
    unlink(uuid_link);
    unlink(link);
    unlink(orig);
    unlink(dev);
    rmdir(dir);
    TEST_PASS("test_toram_foreign_bootle_usb");
}

/* FAT32 stick (Rufus, setup_usb.sh): no ISO UUID link, so the stick's own volume serial stands in; media change re-arms. */
static void test_toram_fat32_uuid_and_change(void) {
    TEST_START("test_toram_fat32_uuid_and_change");
    char dir[] = "/tmp/bootle_fat32_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "Temp dir");
    char sdb1[128], sdc1[128], uuids[128], fat[160], other[160], bad[160], uuid[48] = "keep";
    snprintf(sdb1, sizeof(sdb1), "%s/sdb1", dir);
    snprintf(sdc1, sizeof(sdc1), "%s/sdc1", dir);
    snprintf(uuids, sizeof(uuids), "%s/by-uuid", dir);
    ASSERT_INT_EQ(mkdir(uuids, 0700), 0, "UUID dir");
    snprintf(fat, sizeof(fat), "%s/A1B2-C3D4", uuids);
    snprintf(other, sizeof(other), "%s/0000-1111", uuids);
    snprintf(bad, sizeof(bad), "%s/x..y", uuids);
    FILE *f = fopen(sdb1, "w");
    if (f) fclose(f);
    f = fopen(sdc1, "w");
    if (f) fclose(f);
    ASSERT_TRUE(!usb_monitor_find_disk_uuid(uuids, "sdb", uuid, sizeof(uuid)) && strcmp(uuid, "keep") == 0, "None: untouched");
    ASSERT_INT_EQ(symlink(sdc1, other), 0, "Another disk's UUID");
    ASSERT_INT_EQ(symlink(sdb1, bad), 0, "Unsafe name");
    ASSERT_TRUE(!usb_monitor_find_disk_uuid(uuids, "sdb", uuid, sizeof(uuid)), "Other disk and unsafe names skipped");
    ASSERT_INT_EQ(symlink(sdb1, fat), 0, "FAT32 serial of the live stick");
    ASSERT_TRUE(usb_monitor_find_disk_uuid(uuids, "sdb", uuid, sizeof(uuid)), "Found");
    ASSERT_STR_EQ(uuid, "A1B2-C3D4", "Volume serial taken");

    usb_monitor_t mon = {.fd = -1, .live_mode = LIVE_MEDIUM_TORAM, .live_disk = "sdb", .live_present = true};
    memcpy(mon.ram_uuid, uuid, sizeof(mon.ram_uuid));
    usb_uevent_t rm_ev = {USB_EVT_REMOVE, "block", "disk", "sdb"}, chg = {USB_EVT_CHANGE, "block", "disk", "sr0"};
    bool ch = false, rm = false, re = false;
    usb_monitor_apply_event(&mon, &rm_ev, &ch, &rm, &re);
    ASSERT_TRUE(rm && !mon.live_present && !mon.relabel_pending, "Removed; not armed by the remove");
    usb_monitor_apply_event(&mon, &chg, &ch, &rm, &re);
    ASSERT_TRUE(mon.relabel_pending && !re, "Media change arms the check");
    unlink(fat);
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, uuids, "/nonexistent", NULL, &re) && mon.relabel_pending, "udev not done: stays armed");
    ASSERT_INT_EQ(symlink(sdc1, fat), 0, "Same stick back as sdc");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, uuids, "/nonexistent", NULL, &re) && re && mon.live_present, "Found by serial");
    ASSERT_STR_EQ(mon.live_disk, "sdc", "New name taken");
    unlink(fat);
    unlink(bad);
    unlink(other);
    unlink(sdc1);
    unlink(sdb1);
    rmdir(uuids);
    rmdir(dir);
    TEST_PASS("test_toram_fat32_uuid_and_change");
}

static void test_meta_parse_compare(void) {
    TEST_START("test_meta_parse_compare");
    bootle_meta_t ram, usb;
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=1.4.2-beta\nschema=1\niso_uuid=2026-01-01-00-00-00-00\n"), &ram), "Parse");
    ASSERT_STR_EQ(ram.version, "1.4.2-beta", "Version");
    ASSERT_INT_EQ(ram.schema, 1, "Schema");
    ASSERT_STR_EQ(ram.iso_uuid, "2026-01-01-00-00-00-00", "UUID");
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=1.4.2-beta\r\nschema=1\r\niso_uuid=2026-01-01-00-00-00-00"), &usb), "CRLF");
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_EXACT, "Same build");
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=1.3.9\nschema=1\niso_uuid=2025-06-01-00-00-00-00\n"), &usb), "Older");
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_OLDER, "Older build, same schema");
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=v1.10.0\nschema=1\niso_uuid=2027-01-01-00-00-00-00\n"), &usb), "Newer");
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_NEWER, "Newer build, same schema");
    usb.schema = 2;
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_INCOMPATIBLE, "Newer schema");
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=1.4.2\nschema=1\niso_uuid=2026-02-02-00-00-00-00"), &usb), "Rebuild");
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_OLDER, "Same version, other build");
    ASSERT_TRUE(usb_monitor_parse_meta(UEV("version=dev\n"), &usb), "Dev build");
    ASSERT_INT_EQ(usb_monitor_compare_meta(&ram, &usb), USB_COMPAT_UNKNOWN, "No semver");
    ASSERT_TRUE(!usb_monitor_parse_meta(UEV("iso_uuid=../../sda\n"), &usb), "Path in UUID rejected");
    ASSERT_TRUE(!usb_monitor_parse_meta(UEV("version=1.0\nschema=x1\n"), &usb), "Bad schema");
    ASSERT_TRUE(!usb_monitor_parse_meta(UEV("garbage\nfoo=bar\n"), &usb), "No known keys");
    ASSERT_TRUE(!usb_monitor_parse_meta(UEV("version=1.0\0evil\n"), &usb), "Embedded NUL");
    TEST_PASS("test_meta_parse_compare");
}

static void write_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

/* <dir>/sys/block/<disk>/device -> USB mass storage SCSI device; the USB attributes sit 4 levels up on <port>. */
static void fake_usb_disk(const char *dir, const char *disk, const char *port, const char *vid, const char *pid,
                          const char *serial, const char *mfr, const char *prod) {
    char usb[512], scsi[600], blk[512], path[700], cmd[1400];
    snprintf(usb, sizeof(usb), "%s/sys/devices/pci0000:00/usb1/%s", dir, port);
    snprintf(scsi, sizeof(scsi), "%s/%s:1.0/host0/target0:0:0/0:0:0:0", usb, port);
    snprintf(blk, sizeof(blk), "%s/sys/block/%s", dir, disk);
    snprintf(cmd, sizeof(cmd), "mkdir -p '%s' '%s'", scsi, blk);
    if (system(cmd) != 0) return;
    const char *vals[][2] = {{"idVendor", vid}, {"idProduct", pid}, {"serial", serial}, {"manufacturer", mfr}, {"product", prod}};
    for (size_t i = 0; i < 5; i++) {
        if (!vals[i][1]) continue;
        snprintf(path, sizeof(path), "%s/%s", usb, vals[i][0]);
        write_file(path, vals[i][1]);
    }
    snprintf(path, sizeof(path), "%s/device", blk);
    if (symlink(scsi, path) != 0) return;
}

static void test_hw_id_parse_read_match(void) {
    TEST_START("test_hw_id_parse_read_match");
    usb_hw_id_t a, b;
    ASSERT_TRUE(usb_monitor_parse_hw_id(UEV("vid=0781\npid=5583\nserial= 4C53 \nmanufacturer=SanDisk\nproduct=Ultra Fit\n"), &a),
                "Parse");
    ASSERT_STR_EQ(a.serial, "4C53", "Serial trimmed");
    char label[192];
    usb_monitor_format_hw_label(&a, label, sizeof(label));
    ASSERT_STR_EQ(label, "SanDisk Ultra Fit (0781:5583)", "Label");
    b = a;
    b.manufacturer[0] = b.product[0] = '\0';
    usb_monitor_format_hw_label(&b, label, sizeof(label));
    ASSERT_STR_EQ(label, "0781:5583", "Label without strings");
    b.vid[0] = '\0';
    usb_monitor_format_hw_label(&b, label, sizeof(label));
    ASSERT_STR_EQ(label, "", "No vid: no label");
    ASSERT_TRUE(!usb_monitor_parse_hw_id(UEV("vid=0781\nserial=1\n"), &b), "No pid");
    /* The device chooses its strings: escapes and newlines go, 63 bytes kept (same rule as bootle-ram-lock). */
    char raw[160] = "serial=\x1b[2J";
    memset(raw + 11, 'A', 70);
    snprintf(raw + 81, sizeof(raw) - 81, "\nvid=0781\npid=5583\nvid=dead\n");
    ASSERT_TRUE(usb_monitor_parse_hw_id(raw, strlen(raw), &b), "Hostile serial parses");
    ASSERT_TRUE(strlen(b.serial) == 63 && strncmp(b.serial, "[2JAAAA", 7) == 0 && !strchr(b.serial, 0x1b), "Sanitized, cut");
    ASSERT_STR_EQ(b.vid, "0781", "First vid line wins");

    ASSERT_TRUE(usb_monitor_hw_matches(&a, &a), "Same stick");
    b = a;
    snprintf(b.serial, sizeof(b.serial), "OTHER");
    ASSERT_TRUE(!usb_monitor_hw_matches(&a, &b), "Same model, other serial");
    a.serial[0] = '\0';
    ASSERT_TRUE(usb_monitor_hw_matches(&a, &b), "Original has no serial: vid/pid decide");
    snprintf(b.pid, sizeof(b.pid), "5581");
    ASSERT_TRUE(!usb_monitor_hw_matches(&a, &b), "Other pid");
    memset(&b, 0, sizeof(b));
    ASSERT_TRUE(!usb_monitor_hw_matches(&b, &b), "Unknown original matches nothing");

    char dir[] = "/tmp/bootle_hwid_XXXXXX", sys_block[64], cmd[384];
    ASSERT_TRUE(mkdtemp(dir) != NULL, "Temp dir");
    snprintf(sys_block, sizeof(sys_block), "%s/sys/block", dir);
    fake_usb_disk(dir, "sdb", "1-1", "0781\n", "5583\n", "4C53 \n", "SanDisk\n", "Ultra Fit\n");
    ASSERT_TRUE(usb_monitor_read_disk_hw_id("/dev/sdb", sys_block, &b), "Read from sysfs");
    ASSERT_TRUE(strcmp(b.vid, "0781") == 0 && strcmp(b.serial, "4C53") == 0 && strcmp(b.product, "Ultra Fit") == 0,
                "sysfs values trimmed like the pin file");
    ASSERT_TRUE(!usb_monitor_read_disk_hw_id("../sdb", sys_block, &b) && !b.vid[0], "Path in name rejected");
    char vda[160], vdev[160];
    snprintf(vda, sizeof(vda), "%s/sys/devices/pci0000:00/virtio1/block/vda", dir);
    snprintf(cmd, sizeof(cmd), "mkdir -p '%s' '%s/vda'", vda, sys_block);
    ASSERT_INT_EQ(system(cmd), 0, "virtio dirs");
    snprintf(vdev, sizeof(vdev), "%s/vda/device", sys_block);
    ASSERT_INT_EQ(symlink(vda, vdev), 0, "virtio link");
    ASSERT_TRUE(!usb_monitor_read_disk_hw_id("vda", sys_block, &b), "VM disk: no USB parent");
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    ASSERT_INT_EQ(system(cmd), 0, "Cleanup");
    TEST_PASS("test_hw_id_parse_read_match");
}

/* Two sticks of one ISO: the UUID and label links name the clone (udev linked it last); the original still wins by hardware.
 * Clone alone: flagged with its hardware label, never taken as the live disk. */
static void test_toram_clone_vs_original(void) {
    TEST_START("test_toram_clone_vs_original");
    char dir[] = "/tmp/bootle_clone_XXXXXX", sys_block[64], sdc1[64], label[80], uuid_link[96], cmd[96];
    ASSERT_TRUE(mkdtemp(dir) != NULL, "Temp dir");
    snprintf(sys_block, sizeof(sys_block), "%s/sys/block", dir);
    snprintf(sdc1, sizeof(sdc1), "%s/sdc1", dir);
    snprintf(label, sizeof(label), "%s/BOOTLE_LIVE", dir);
    snprintf(uuid_link, sizeof(uuid_link), "%s/2026-01-01-00-00-00-00", dir);
    write_file(sdc1, "");
    ASSERT_INT_EQ(symlink(sdc1, label), 0, "Label of the clone");
    ASSERT_INT_EQ(symlink(sdc1, uuid_link), 0, "Same ISO UUID, link points at the clone");
    fake_usb_disk(dir, "sdc", "1-2", "0951", "1666", "CLONE01", "Kingston", "DataTraveler");
    fake_usb_disk(dir, "sdb", "1-1", "0781", "5583", "4C53", "SanDisk", "Ultra Fit");
    usb_monitor_t mon = {.fd = -1, .live_mode = LIVE_MEDIUM_TORAM, .live_disk = "sdb", .relabel_pending = true,
                         .ram_uuid = "2026-01-01-00-00-00-00"};
    ASSERT_TRUE(usb_monitor_parse_hw_id(UEV("vid=0781\npid=5583\nserial=4C53\n"), &mon.orig_hw), "Pin");
    bool re = false;
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, dir, label, sys_block, &re) && re, "Original wins over the clone's links");
    ASSERT_STR_EQ(mon.live_disk, "sdb", "Live disk is the original");
    ASSERT_TRUE(!mon.foreign_bootle_usb, "Original present: no clone warning");

    snprintf(cmd, sizeof(cmd), "rm -rf '%s/sdb'", sys_block);
    ASSERT_INT_EQ(system(cmd), 0, "Original unplugged");
    mon.live_present = false;
    mon.relabel_pending = true;
    re = false;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, label, sys_block, &re) && !re && !mon.live_present,
                "Clone with this build's UUID is not the original");
    ASSERT_TRUE(mon.foreign_bootle_usb && strcmp(mon.foreign_disk, "sdc") == 0, "Clone flagged with its disk");
    ASSERT_STR_EQ(mon.foreign_hw_label, "Kingston DataTraveler (0951:1666)", "Clone's hardware named");
    usb_uevent_t add = {USB_EVT_ADD, "block", "disk", "sdb"};
    bool ch = false, rm = false;
    usb_monitor_apply_event(&mon, &add, &ch, &rm, &re);
    ASSERT_TRUE(!re && !mon.live_present, "Pinned hardware: the name alone is no re-insert");
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    ASSERT_INT_EQ(system(cmd), 0, "Cleanup");
    TEST_PASS("test_toram_clone_vs_original");
}

static void test_refresh_keeps_target(void) {
    TEST_START("test_refresh_keeps_target");
    bootle_context_t ctx = {0};
    ctx.mock_drives = true;
    static tui_app_state_t app;
    tui_app_state_init(&app, &ctx);
    int n = app.drive_count, t = -1;
    for (int i = 0; i < n; i++) app.drives[i].is_target = false;
    for (int i = 0; i < n && t < 0; i++)
        if (strcmp(app.drives[i].name, "/dev/nvme0n1p1") == 0) t = i;
    ASSERT_TRUE(t >= 0 && n < MAX_DRIVES, "Mock drives present");
    app.drives[t].is_target = true;
    app.drives[t].is_ro_mounted = true;
    app.drive_cursor = t;
    snprintf(app.drives[n].name, sizeof(app.drives[n].name), "/dev/mapper/bootle_target_luks");
    snprintf(app.drives[n].size, sizeof(app.drives[n].size), "Decrypted");
    app.drive_count = n + 1;

    pane_refresh_drives(&app, &ctx);
    int kept = -1, luks = -1, targets = 0;
    for (int i = 0; i < app.drive_count; i++) {
        if (kept < 0 && strcmp(app.drives[i].name, "/dev/nvme0n1p1") == 0) kept = i;
        if (strcmp(app.drives[i].name, "/dev/mapper/bootle_target_luks") == 0) luks = i;
        targets += app.drives[i].is_target;
    }
    ASSERT_TRUE(kept >= 0 && app.drives[kept].is_target && app.drives[kept].is_ro_mounted, "Target and mount kept by name");
    ASSERT_INT_EQ(targets, 1, "Still one target");
    ASSERT_INT_EQ(app.drive_cursor, kept, "Cursor follows its drive");
    ASSERT_TRUE(luks >= 0, "Unlocked volume survives the rescan");
    ASSERT_TRUE(strstr(app.status_msg, "refreshed") != NULL, "Status says so");
    pthread_mutex_destroy(&app.log_lock);
    TEST_PASS("test_refresh_keeps_target");
}

/* An opened LUKS volume or array whose node is gone leaves the list, and the scan target with it. */
static void test_refresh_drops_vanished_volume(void) {
    TEST_START("test_refresh_drops_vanished_volume");
    static const char *const GONE[] = {"/dev/mapper/bootle_test_gone", "/dev/md987"};
    bootle_context_t ctx = {0};
    static tui_app_state_t app;
    tui_app_state_init(&app, &ctx);
    for (int i = 0; i < 2; i++) {
        memset(app.drives, 0, sizeof(app.drives));
        snprintf(app.drives[0].name, sizeof(app.drives[0].name), "%s", GONE[i]);
        app.drives[0].is_target = true;
        app.drive_count = 1;
        pane_refresh_drives(&app, &ctx);
        int listed = 0, targets = 0;
        for (int j = 0; j < app.drive_count; j++) {
            listed += strcmp(app.drives[j].name, GONE[i]) == 0;
            targets += app.drives[j].is_target;
        }
        ASSERT_INT_EQ(listed, 0, "Vanished volume dropped");
        ASSERT_INT_EQ(targets, 0, "No other drive becomes the target");
        ASSERT_TRUE(strstr(app.status_msg, "target is gone") != NULL, "Status says so");
    }
    pthread_mutex_destroy(&app.log_lock);
    TEST_PASS("test_refresh_drops_vanished_volume");
}

static void put_net_attr(const char *dir, const char *ifc, const char *attr, const char *value) {
    char path[300];
    snprintf(path, sizeof(path), "%s/%s", dir, ifc);
    mkdir(path, 0700);
    snprintf(path, sizeof(path), "%s/%s/%s", dir, ifc, attr);
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%s\n", value);
    fclose(f);
}

static void test_net_state(void) {
    TEST_START("test_net_state");
    char dir[] = "/tmp/bootle_net_XXXXXX", cmd[64], path[128];
    ASSERT_TRUE(mkdtemp(dir) != NULL, "temp dir");
    put_net_attr(dir, "lo", "operstate", "unknown");
    put_net_attr(dir, "lo", "flags", "0x9");
    put_net_attr(dir, "eth0", "operstate", "down");
    snprintf(path, sizeof(path), "%s/bonding_masters", dir);
    FILE *f = fopen(path, "w");
    if (f) fclose(f);
    net_state_t down = pane_net_state(dir);
    put_net_attr(dir, "tun0", "operstate", "unknown");
    net_state_t no_flags = pane_net_state(dir);
    put_net_attr(dir, "tun0", "flags", "0x1090");
    net_state_t tun_down = pane_net_state(dir);
    put_net_attr(dir, "tun0", "flags", "0x1091");
    net_state_t tun_up = pane_net_state(dir);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    ASSERT_INT_EQ(rc, 0, "cleanup");
    ASSERT_INT_EQ(down, NET_DOWN, "only loopback up");
    ASSERT_INT_EQ(no_flags, NET_UNKNOWN, "state unknown and flags unreadable");
    ASSERT_INT_EQ(tun_down, NET_DOWN, "unknown without IFF_UP");
    ASSERT_INT_EQ(tun_up, NET_UP, "unknown with IFF_UP");
    ASSERT_INT_EQ(pane_net_state(dir), NET_UNKNOWN, "sysfs unreadable is not an air gap");
    TEST_PASS("test_net_state");
}

int main(void) {
    logger_init(LOG_LEVEL_CRITICAL, NULL);
    printf("\n--- Running USB Monitor Tests ---\n");
    test_parse_uevent();
    test_cmdline_toram();
    test_parse_live_mount();
    test_dev_matches_disk();
    test_live_remove_reinsert();
    test_toram_relabel();
    test_toram_foreign_bootle_usb();
    test_toram_fat32_uuid_and_change();
    test_meta_parse_compare();
    test_hw_id_parse_read_match();
    test_toram_clone_vs_original();
    test_refresh_keeps_target();
    test_refresh_drops_vanished_volume();
    test_net_state();
    TEST_SUMMARY();
    return 0;
}
