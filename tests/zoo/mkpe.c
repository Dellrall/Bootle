/**
 * @file mkpe.c
 * @brief Zoo fixture writer: mkpe <mode> <out>. Harmless look-alikes of boot files, never real boot code.
 *   signed|tampered|unsigned  1 KiB PE; tampered patches one byte after signing
 *   resource                  unsigned PE that is no EFI program, as Windows' bootres.dll.mui
 *   garbage                   PE with a junk certificate table, as an OEM capsule (.cap, .rcv) looks to bootle
 *   stub                      unsigned Linux EFI-stub kernel ("HdrS" at 0x202) with an 8 KiB high-entropy section
 *   software                  SOFTWARE hive: Windows' sample IFEO key and a Run value naming a powershell_notes folder
 *   bcd                       BCD store: the Windows loader and a WinRE loader from system32\boot
 *   evtx                      Security.evtx with 40 events and stale "LogFileCleared" only past FreeSpaceOffset
 */
#include "../hive_fixture.h"
#include "../pe_fixture.h"

static uint8_t g_buf[4096 + 65536];

/* An OS loader object {guid} whose application path is app. */
static uint32_t bcd_loader(hv_t *h, const char *guid, const char *app) {
    uint32_t ap = hv_string(h, "Element", app);
    uint32_t el = hv_key(h, "12000002", NULL, 0, &ap, 1);
    uint32_t ty = hv_dword(h, "Type", 0x10200003u);
    uint32_t parts[] = { hv_key(h, "Description", NULL, 0, &ty, 1), hv_key(h, "Elements", &el, 1, NULL, 0) };
    return hv_key(h, guid, parts, 2, NULL, 0);
}

static size_t build(const char *mode) {
    uint8_t *b = g_buf;
    if (strcmp(mode, "unsigned") == 0) return build_pe(b, sizeof(g_buf), true, false);
    if (strcmp(mode, "resource") == 0) {
        size_t len = build_pe(b, sizeof(g_buf), true, false);
        b[0x84 + 20 + 68] = 2;                     // IMAGE_SUBSYSTEM_WINDOWS_GUI
        return len;
    }
    if (strcmp(mode, "garbage") == 0) return build_pe(b, sizeof(g_buf), true, true);
    if (strcmp(mode, "signed") == 0 || strcmp(mode, "tampered") == 0) {
        size_t len = sign_pe(b, 0x1000);
        if (mode[0] == 't') b[0x200] ^= 0xFF;   // one section byte patched after signing
        return len;
    }
    if (strcmp(mode, "stub") == 0) {
        build_pe(b, 0x2200, true, false);
        size_t sect = 0x84 + 20 + 0xF0;
        b[sect + 16] = 0x00; b[sect + 17] = 0x20;  // SizeOfRawData = 0x2000
        b[sect + 39] = 0x20;                       // IMAGE_SCN_MEM_EXECUTE
        uint32_t x = 2463534242u;
        for (size_t i = 0x200; i < 0x2200; i++) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            b[i] = (uint8_t)x;                     // the compressed kernel a stub carries
        }
        memcpy(b + 0x202, "HdrS", 4);
        return 0x2200;
    }
    hv_t h;
    if (strcmp(mode, "software") == 0) {
        hv_init(&h, b, 0x3000);
        uint32_t dbg = hv_string(&h, "Debugger", "ntsd -d");
        uint32_t sample = hv_key(&h, "Your Image File Name Here without a path", NULL, 0, &dbg, 1);
        uint32_t ifeo = hv_key(&h, "Image File Execution Options", &sample, 1, NULL, 0);
        uint32_t ntcur = hv_key(&h, "CurrentVersion", &ifeo, 1, NULL, 0);
        uint32_t nt = hv_key(&h, "Windows NT", &ntcur, 1, NULL, 0);
        uint32_t run_v = hv_string(&h, "Notes", "notepad.exe C:\\Users\\alice\\powershell_notes\\readme.txt");
        uint32_t run = hv_key(&h, "Run", NULL, 0, &run_v, 1);
        uint32_t cur = hv_key(&h, "CurrentVersion", &run, 1, NULL, 0);
        uint32_t win = hv_key(&h, "Windows", &cur, 1, NULL, 0);
        uint32_t ms_kids[] = { win, nt };
        uint32_t ms = hv_key(&h, "Microsoft", ms_kids, 2, NULL, 0);
        return hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0));
    }
    if (strcmp(mode, "bcd") == 0) {
        hv_init(&h, b, 0x3000);
        uint32_t objs[] = { bcd_loader(&h, "{a}", "\\Windows\\system32\\winload.efi"),
                            bcd_loader(&h, "{b}", "\\Windows\\system32\\boot\\winload.efi") };
        uint32_t o = hv_key(&h, "Objects", objs, 2, NULL, 0);
        return hv_root(&h, hv_key(&h, "NewStoreRoot", &o, 1, NULL, 0));
    }
    if (strcmp(mode, "evtx") == 0) {
        memcpy(b, "ElfFile", 8);
        uint8_t *c = b + 4096;
        memcpy(c, "ElfChnk", 8);
        uint64_t first = 1, last = 40;
        uint32_t free_off = 4096;
        memcpy(c + 24, &first, 8);
        memcpy(c + 32, &last, 8);
        memcpy(c + 48, &free_off, 4);
        memcpy(c + 512, "**\0\0", 4);
        static const char name[] = "LogFileCleared";  // left over from a recycled chunk, in the slack
        for (size_t i = 0; i < sizeof(name) - 1; i++) c[free_off + 1000 + 2 * i] = (uint8_t)name[i];
        return sizeof(g_buf);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s signed|tampered|unsigned|resource|garbage|stub|software|bcd|evtx <out>\n", argv[0]);
        return 2;
    }
    size_t len = build(argv[1]);
    FILE *fp = len ? fopen(argv[2], "wb") : NULL;
    if (!fp || fwrite(g_buf, 1, len, fp) != len || fclose(fp) != 0) {
        fprintf(stderr, "mkpe: cannot write %s\n", argv[2]);
        return 1;
    }
    return 0;
}
