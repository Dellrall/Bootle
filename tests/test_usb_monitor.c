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
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, &re) && !re, "No label link yet");
    FILE *f = fopen(dev, "w");
    ASSERT_TRUE(f != NULL, "Fake partition");
    if (f) fclose(f);
    ASSERT_INT_EQ(symlink(dev, link), 0, "Label link");
    mon.live_mode = LIVE_MEDIUM_BACKED;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, &re) && !re, "Backed mode ignores the label");
    mon.live_mode = LIVE_MEDIUM_TORAM;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, &re) && !re, "No block add yet (mid-unplug): no re-insert");
    usb_uevent_t add = {USB_EVT_ADD, "block", "disk", "sdc"};
    bool ch = false, rm = false;
    usb_monitor_apply_event(&mon, &add, &ch, &rm, &re);
    ASSERT_TRUE(mon.relabel_pending && !re, "Add of another name arms the label check");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, dir, link, &re) && re && mon.live_present, "toram: label found again");
    ASSERT_STR_EQ(mon.live_disk, "sdc", "Re-inserted under a new name");
    re = false;
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, &re) && !re, "Already present: no repeat");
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
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, dir, link, &re) && !re, "Label without our UUID: not the original");
    ASSERT_TRUE(mon.foreign_bootle_usb && strcmp(mon.foreign_disk, "sdb") == 0, "Other Bootle USB flagged with its disk");
    mon.foreign_bootle_usb = false;
    usb_monitor_check_relabel(&mon, dir, link, &re);
    ASSERT_TRUE(!mon.foreign_bootle_usb, "Reported once per stick");
    ASSERT_INT_EQ(symlink(orig, uuid_link), 0, "UUID link of the original");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, dir, link, &re) && re && mon.live_present, "Original found by UUID");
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
    ASSERT_TRUE(!usb_monitor_check_relabel(&mon, uuids, "/nonexistent", &re) && mon.relabel_pending, "udev not done: stays armed");
    ASSERT_INT_EQ(symlink(sdc1, fat), 0, "Same stick back as sdc");
    ASSERT_TRUE(usb_monitor_check_relabel(&mon, uuids, "/nonexistent", &re) && re && mon.live_present, "Found by serial");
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
    test_refresh_keeps_target();
    TEST_SUMMARY();
    return 0;
}
