/**
 * @file test_persistence_mgr.c
 * @brief Unit tests for Tails-style LUKS persistence manager.
 */
#include "test_framework.h"
#include "persistence_mgr.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void put_file(const char *dir, const char *name, const char *text) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (f) { fputs(text, f); fclose(f); }
}

/* The partition must come from the disk live-boot booted from, never a same-named one on a suspect disk. */
static void test_find_data_partition_on_boot_disk_only(void) {
    TEST_START("test_find_data_partition_on_boot_disk_only");
    char root[] = "/tmp/bootle_persist_XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL, "mkdtemp");
    char cmd[2048], sys[64], dev[128], sdb[128], nvme[128];
    snprintf(sys, sizeof(sys), "%.32s/sys", root);
    snprintf(sdb, sizeof(sdb), "%.40s/devices/pci0/block/sdb", sys);
    snprintf(nvme, sizeof(nvme), "%.40s/devices/pci1/block/nvme0n1", sys);
    snprintf(cmd, sizeof(cmd), "mkdir -p %s/sdb1 %s/sdb2 %s/nvme0n1p3 %s/dev/block && "
             "ln -s ../../devices/pci0/block/sdb/sdb1 %s/dev/block/8:17 && touch %s/sdb1/partition %s/sdb2/partition",
             sdb, sdb, nvme, sys, sys, sdb, sdb);
    ASSERT_TRUE(system(cmd) == 0, "fixture tree");
    put_file(sdb, "sdb1/uevent", "MAJOR=8\nMINOR=17\nDEVNAME=sdb1\nPARTNAME=BOOTLE_LIVE\n");
    put_file(sdb, "sdb2/uevent", "MAJOR=8\nMINOR=18\nDEVNAME=sdb2\nPARTNAME=BOOTLE_DATA\n");
    put_file(nvme, "nvme0n1p3/uevent", "DEVNAME=nvme0n1p3\nPARTNAME=BOOTLE_DATA\n");
    put_file(root, "live", "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n"
                           "31 22 8:17 / /run/live/medium ro,noatime - vfat /dev/sdb1 ro\n");
    put_file(root, "nolive", "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n");
    char live[300], nolive[300];
    snprintf(live, sizeof(live), "%s/live", root);
    snprintf(nolive, sizeof(nolive), "%s/nolive", root);

    bootle_error_t found = persistence_find_data_partition(live, sys, dev, sizeof(dev));
    char disk[PATH_MAX] = "", dev_nl[128];
    bootle_error_t boot_disk = persistence_find_boot_disk(live, sys, disk, sizeof(disk));
    size_t dl = strlen(disk);
    bootle_error_t not_live = persistence_find_data_partition(nolive, sys, dev_nl, sizeof(dev_nl));
    put_file(sdb, "sdb2/uevent", "DEVNAME=sdb2\nPARTNAME=OTHER\n");
    char dev2[128] = "";
    bootle_error_t decoy_only = persistence_find_data_partition(live, sys, dev2, sizeof(dev2));
    /* Added by partx after boot: no PARTNAME in sysfs, the GPT name only in udev's database. */
    snprintf(cmd, sizeof(cmd), "mkdir -p %s/sdb3 %s/run/udev/data", sdb, root);
    ASSERT_TRUE(system(cmd) == 0, "fixture udev db");
    put_file(sdb, "sdb3/uevent", "MAJOR=8\nMINOR=19\nDEVNAME=sdb3\n");
    snprintf(cmd, sizeof(cmd), "%s/run/udev/data", root);
    put_file(cmd, "b8:19", "S:disk/by-partlabel/BOOTLE_DATA\nE:ID_PART_ENTRY_NAME=BOOTLE_DATA\n");
    char dev3[128] = "";
    bootle_error_t via_udev = persistence_find_data_partition(live, sys, dev3, sizeof(dev3));
    snprintf(cmd, sizeof(cmd), "rm -rf %s", root);
    if (system(cmd) != 0) perror("rm");

    ASSERT_INT_EQ(found, BOOTLE_OK, "BOOTLE_DATA found on the boot disk");
    ASSERT_INT_EQ(boot_disk, BOOTLE_OK, "boot disk found from the live medium mount");
    ASSERT_TRUE(dl > 10 && strcmp(disk + dl - 10, "/block/sdb") == 0, "boot disk is the medium's whole disk, not its partition");
    ASSERT_STR_EQ(dev, "/dev/sdb2", "partition is the boot disk's, not the suspect disk's");
    ASSERT_INT_EQ(not_live, BOOTLE_ERR_NOT_FOUND, "no live medium mounted -> not found");
    ASSERT_INT_EQ(decoy_only, BOOTLE_ERR_NOT_FOUND, "same-named partition on another disk is ignored");
    ASSERT_INT_EQ(via_udev, BOOTLE_OK, "partition added after boot is found by its udev GPT name");
    ASSERT_STR_EQ(dev3, "/dev/sdb3", "udev fallback returns the new partition");
    TEST_PASS("test_find_data_partition_on_boot_disk_only");
}

/* toram: /run/live/medium is a tmpfs, so the stick is found by ISO UUID and pinned USB hardware, never a clone. */
static void test_find_boot_disk_toram(void) {
    TEST_START("test_find_boot_disk_toram");
    char root[] = "/tmp/bootle_toram_XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL, "mkdtemp");
    char cmd[2048], sys[64], live[64], dev[128] = "", disk[PATH_MAX];
    snprintf(sys, sizeof(sys), "%.32s/sys", root);
    snprintf(live, sizeof(live), "%.32s/live", root);
    /* sdb and sdc: same ISO UUID, different USB serial; sdd: a suspect disk with a BOOTLE_DATA decoy */
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir -p etc run/udev/data sys/block && echo ISO-1 > etc/bootle-live.uuid && i=1 && "
             "for d in sdb sdc sdd; do u=sys/devices/usb$i; mkdir -p $u/host/block/$d/${d}4 && "
             "echo 0781 > $u/idVendor; echo 5583 > $u/idProduct; echo SER$i > $u/serial; "
             "ln -s ../../../host $u/host/block/$d/device; ln -s ../devices/usb$i/host/block/$d sys/block/$d; "
             "echo 8:${i}0 > $u/host/block/$d/dev; echo 8:${i}4 > $u/host/block/$d/${d}4/dev; "
             "printf 'DEVNAME=%%s4\\nPARTNAME=BOOTLE_DATA\\n' $d > $u/host/block/$d/${d}4/uevent; i=$((i+1)); done; "
             "for n in 10 20; do echo E:ID_FS_UUID=ISO-1 > run/udev/data/b8:$n; done; echo E:ID_FS_UUID=X > run/udev/data/b8:30",
             root);
    ASSERT_TRUE(system(cmd) == 0, "fixture tree");
    put_file(root, "live", "31 22 0:24 / /run/live/medium ro,relatime - tmpfs /dev/shm ro\n");

    bootle_error_t two = persistence_find_boot_disk(live, sys, disk, sizeof(disk));
    put_file(root, "run/bootle-boot-usb.id", "vid=0781\npid=5583\nserial=SER2\n");
    bootle_error_t pinned = persistence_find_data_partition(live, sys, dev, sizeof(dev));
    put_file(root, "run/bootle-boot-usb.id", "vid=0781\npid=5583\nserial=GONE\n");
    bootle_error_t gone = persistence_find_boot_disk(live, sys, disk, sizeof(disk));
    snprintf(cmd, sizeof(cmd), "rm -rf %s/run/bootle-boot-usb.id %s/run/udev/data/b8:20", root, root);
    ASSERT_TRUE(system(cmd) == 0, "drop pin and clone");
    char dev1[128] = "";
    bootle_error_t uuid_only = persistence_find_data_partition(live, sys, dev1, sizeof(dev1));
    snprintf(cmd, sizeof(cmd), "rm -rf %s", root);
    if (system(cmd) != 0) perror("rm");

    ASSERT_INT_EQ(two, BOOTLE_ERR_NOT_FOUND, "two sticks of one ISO and no pin: neither is taken");
    ASSERT_INT_EQ(pinned, BOOTLE_OK, "the pinned stick wins over its clone");
    ASSERT_STR_EQ(dev, "/dev/sdc4", "report partition of the pinned stick");
    ASSERT_INT_EQ(gone, BOOTLE_ERR_NOT_FOUND, "boot stick unplugged: a clone is not taken for it");
    ASSERT_INT_EQ(uuid_only, BOOTLE_OK, "no pin, one disk with the ISO UUID");
    ASSERT_STR_EQ(dev1, "/dev/sdb4", "its report partition, not the decoy's");
    TEST_PASS("test_find_boot_disk_toram");
}

static void test_persistence_init_rejects_non_dev(void) {
    TEST_START("test_persistence_init_rejects_non_dev");
    persistence_mgr_t mgr;
    ASSERT_INT_EQ(persistence_init(&mgr, "sdb2"), BOOTLE_ERR_INVALID_ARG, "Relative device rejected");
    ASSERT_INT_EQ(persistence_init(&mgr, "../x"), BOOTLE_ERR_INVALID_ARG, "Traversal path rejected");
    TEST_PASS("test_persistence_init_rejects_non_dev");
}

static void test_persistence_nonroot(void) {
    TEST_START("test_persistence_nonroot");
    persistence_mgr_t mgr;
    ASSERT_INT_EQ(persistence_init(&mgr, "/dev/sdb2"), BOOTLE_OK, "Init on /dev path succeeds");
    ASSERT_TRUE(!persistence_is_unlocked(&mgr), "Initial state must not be UNLOCKED");

    if (geteuid() == 0) {
        printf("  (skipping non-root unlock/lock checks: running as root)\n");
        TEST_PASS("test_persistence_nonroot");
        return;
    }

    persistence_state_t before = mgr.state;
    ASSERT_INT_EQ(persistence_unlock(&mgr, "test_passphrase"), BOOTLE_ERR_PERMISSION_DENIED,
                  "Non-root unlock must be denied");
    ASSERT_INT_EQ(mgr.state, before, "State unchanged after denied unlock");
    ASSERT_INT_EQ(persistence_lock(&mgr), BOOTLE_OK, "Lock when not unlocked is a no-op");
    TEST_PASS("test_persistence_nonroot");
}

/* --storage-status in a later process: /persistence mounted from our partition or mapper is unlocked, a decoy is not. */
static void test_persistence_mounted(void) {
    TEST_START("test_persistence_mounted");
    char dir[] = "/tmp/bootle_mnt_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char plain[300], luks[300], decoy[300];
    snprintf(plain, sizeof(plain), "%s/plain", dir);
    snprintf(luks, sizeof(luks), "%s/luks", dir);
    snprintf(decoy, sizeof(decoy), "%s/decoy", dir);
    put_file(dir, "plain", "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n"
                           "40 22 8:18 / /persistence rw,nosuid - ext4 /dev/sdb2 rw\n");
    put_file(dir, "luks", "40 22 253:0 / /persistence rw shared:5 - ext4 /dev/mapper/bootle_persistence rw\n");
    put_file(dir, "decoy", "40 22 8:3 / /persistence rw - ext4 /dev/nvme0n1p3 rw\n"
                           "41 22 8:18 / /persistence-old rw - ext4 /dev/sdb2 rw\n");
    bool p = persistence_mounted(plain, "/dev/sdb2"), l = persistence_mounted(luks, "/dev/sdb2");
    bool d = persistence_mounted(decoy, "/dev/sdb2"), none = persistence_mounted(plain, "");
    char cmd[400];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) perror("rm");
    ASSERT_TRUE(p, "plain ext4 partition mounted at /persistence");
    ASSERT_TRUE(l, "LUKS mapper mounted at /persistence (optional fields skipped)");
    ASSERT_TRUE(!d, "another device at /persistence or our device elsewhere is not ours");
    ASSERT_TRUE(!none, "no partition -> not mounted");
    TEST_PASS("test_persistence_mounted");
}

static const char *status_json(const persistence_mgr_t *m, bool can_create) {
    static char buf[2048];
    FILE *fp = fmemopen(buf, sizeof(buf), "w");
    if (!fp) return "";
    persistence_write_status_json(fp, m, can_create);
    fclose(fp);
    return buf;
}

static void test_status_json(void) {
    TEST_START("test_status_json");
    persistence_mgr_t m;
    memset(&m, 0, sizeof(m));
    ASSERT_STR_EQ(status_json(&m, true),
                  "{\"state\":\"unavailable\",\"dev\":\"\",\"encrypted\":false,\"mount_point\":\"\","
                  "\"cases_dir\":\"/tmp/bootle-cases\",\"can_create\":true}\n",
                  "no partition: unavailable, reports go to RAM");
    ASSERT_INT_EQ(persistence_init(&m, "/dev/sdz9\"x"), BOOTLE_OK, "init");
    m.encrypted = true;
    ASSERT_STR_EQ(status_json(&m, false),
                  "{\"state\":\"locked\",\"dev\":\"/dev/sdz9\\\"x\",\"encrypted\":true,\"mount_point\":\"\","
                  "\"cases_dir\":\"/tmp/bootle-cases\",\"can_create\":false}\n",
                  "locked: device escaped, no mount point");
    m.state = PERSISTENCE_STATE_UNLOCKED;
    ASSERT_STR_EQ(status_json(&m, false),
                  "{\"state\":\"unlocked\",\"dev\":\"/dev/sdz9\\\"x\",\"encrypted\":true,\"mount_point\":\"/persistence\","
                  "\"cases_dir\":\"/persistence/cases\",\"can_create\":false}\n",
                  "unlocked: reports go to the partition");
    TEST_PASS("test_status_json");
}

int main(void) {
    printf("\n--- Running LUKS Persistence Manager Tests ---\n");
    test_find_boot_disk_toram();
    test_persistence_init_rejects_non_dev();
    test_persistence_nonroot();
    test_find_data_partition_on_boot_disk_only();
    test_persistence_mounted();
    test_status_json();
    TEST_SUMMARY();
    return 0;
}
