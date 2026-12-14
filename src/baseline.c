/**
 * @file baseline.c
 * @brief Boot chain hash list: written once on a known-good machine, compared on later scans.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "baseline.h"
#include "crypto_utils.h"
#include "logger.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define UNREADABLE "unreadable"
#define TREE_MAX_DEPTH 16

void baseline_add_hash(baseline_t *b, const char *label, const char *sha256) {
    if (!b || !label || !sha256) return;
    if (b->count >= BASELINE_MAX) {
        b->truncated = true;
        return;
    }
    baseline_entry_t *e = &b->e[b->count++];
    snprintf(e->label, sizeof(e->label), "%s", label);
    // A newline in a file name would split the line; a planted name must not hide its file.
    for (char *p = e->label; *p; p++)
        if (*p == '\n' || *p == '\r') *p = '?';
    snprintf(e->sha256, sizeof(e->sha256), "%s", sha256);
}

void baseline_add_file(baseline_t *b, const char *label, const char *path) {
    char hex[65];
    baseline_add_hash(b, label, sha256_file_hex(path, hex) ? hex : UNREADABLE);
}

static void walk(baseline_t *b, const char *label, const char *dir, int depth) {
    DIR *d = opendir(dir);
    if (!d) {
        baseline_add_hash(b, label, UNREADABLE);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char path[4096], sub[BASELINE_LABEL_MAX + 256];
        int w = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (w < 0 || (size_t)w >= sizeof(path)) continue;
        snprintf(sub, sizeof(sub), "%s/%s", label, de->d_name);
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISREG(st.st_mode)) baseline_add_file(b, sub, path);
        else if (S_ISDIR(st.st_mode) && depth < TREE_MAX_DEPTH) walk(b, sub, path, depth + 1);
    }
    closedir(d);
}

void baseline_add_tree(baseline_t *b, const char *prefix, const char *dir) {
    if (b && prefix && dir) walk(b, prefix, dir, 0);
}

void baseline_add_device(baseline_t *b, const char *label, const char *dev, size_t bytes) {
    char hex[65];
    baseline_add_hash(b, label, sha256_head_hex(dev, bytes, hex) ? hex : UNREADABLE);
}

/* TSK mode string: "r/rrwxr-xr-x". */
static void mode_str(mode_t m, char out[13]) {
    char t = S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : S_ISCHR(m) ? 'c' : S_ISBLK(m) ? 'b'
           : S_ISFIFO(m) ? 'p' : S_ISSOCK(m) ? 's' : 'r';
    static const char rwx[] = "rwxrwxrwx";
    out[0] = t, out[1] = '/', out[2] = t == 'r' ? 'r' : t;
    for (int i = 0; i < 9; i++) out[3 + i] = (m & (1u << (8 - i))) ? rwx[i] : '-';
    if (m & S_ISUID) out[5] = (m & S_IXUSR) ? 's' : 'S';
    if (m & S_ISGID) out[8] = (m & S_IXGRP) ? 's' : 'S';
    if (m & S_ISVTX) out[11] = (m & S_IXOTH) ? 't' : 'T';
    out[12] = '\0';
}

/* Target file names are hostile: one entry must stay one line with eleven fields. */
static void put_name(FILE *fp, const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f || *p == '|' || *p == '\\') fprintf(fp, "\\x%02x", *p);
        else fputc(*p, fp);
    }
}

static void body_walk(FILE *fp, const char *root, size_t rlen, dev_t dev, int depth, bool hashes) {
    DIR *d = opendir(*root ? root : "/");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char path[4096];
        int w = snprintf(path, sizeof(path), "%s/%s", root, de->d_name);
        if (w < 0 || (size_t)w >= sizeof(path)) continue;
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        char hex[65];
        if (!hashes) {
            char m[13];
            mode_str(st.st_mode, m);
            fputs("0|", fp);
            put_name(fp, path + rlen);
            /* shortcut: crtime is 0, statx btime would fill it; upgrade when a reviewer needs birth times */
            fprintf(fp, "|%llu|%s|%u|%u|%lld|%lld|%lld|%lld|0\n", (unsigned long long)st.st_ino, m,
                    (unsigned)st.st_uid, (unsigned)st.st_gid, (long long)st.st_size, (long long)st.st_atime,
                    (long long)st.st_mtime, (long long)st.st_ctime);
        } else if (S_ISREG(st.st_mode) && (st.st_mode & 0111) && sha256_file_hex(path, hex)) {
            fprintf(fp, "%s  ", hex);
            put_name(fp, path + rlen);
            fputc('\n', fp);
        }
        if (S_ISDIR(st.st_mode) && st.st_dev == dev && depth < TREE_MAX_DEPTH)
            body_walk(fp, path, rlen, dev, depth + 1, hashes);
    }
    closedir(d);
}

static bootle_error_t tree_write(const char *root, const char *path, bool hashes) {
    if (!root || !path) return BOOTLE_ERR_INVALID_ARG;
    struct stat st;
    if (lstat(root, &st) != 0 || !S_ISDIR(st.st_mode)) return BOOTLE_ERR_IO;
    FILE *fp = fopen_output(path, false);
    if (!fp) return BOOTLE_ERR_IO;
    /* Trailing slashes dropped ("/" becomes ""), so every name is root + "/" + rel and prints as "/rel". */
    char base[4096];
    size_t rlen = strlen(root);
    while (rlen > 0 && root[rlen - 1] == '/') rlen--;
    if (rlen >= sizeof(base)) {
        fclose(fp);
        return BOOTLE_ERR_INVALID_ARG;
    }
    memcpy(base, root, rlen);
    base[rlen] = '\0';
    body_walk(fp, base, rlen, st.st_dev, 0, hashes);
    bool ok = !ferror(fp);
    return (fclose(fp) == 0 && ok) ? BOOTLE_OK : BOOTLE_ERR_IO;
}

bootle_error_t bodyfile_write(const char *root, const char *path) {
    return tree_write(root, path, false);
}

bootle_error_t hashlist_write(const char *root, const char *path) {
    return tree_write(root, path, true);
}

bootle_error_t baseline_write(const baseline_t *b, const char *path) {
    if (!b || !path) return BOOTLE_ERR_INVALID_ARG;
    FILE *fp = fopen_output(path, false);
    if (!fp) return BOOTLE_ERR_IO;
    for (int i = 0; i < b->count; i++) fprintf(fp, "%s  %s\n", b->e[i].sha256, b->e[i].label);
    bool ok = !ferror(fp);
    return (fclose(fp) == 0 && ok) ? BOOTLE_OK : BOOTLE_ERR_IO;
}

static bool valid_hash(const char *s, size_t n) {
    if (n == strlen(UNREADABLE) && memcmp(s, UNREADABLE, n) == 0) return true;
    if (n != 64) return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    return true;
}

bootle_error_t baseline_parse(const char *text, size_t len, baseline_t *out) {
    if (!text || !out) return BOOTLE_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    size_t off = 0;
    while (off < len) {
        const char *line = text + off;
        const char *nl = memchr(line, '\n', len - off);
        size_t n = nl ? (size_t)(nl - line) : len - off;
        off += n + (nl ? 1 : 0);
        if (n == 0) continue;
        const char *sep = memchr(line, ' ', n);
        if (!sep || (size_t)(sep - line) + 2 >= n || sep[1] != ' ') return BOOTLE_ERR_CORRUPT_DATA;
        size_t hlen = (size_t)(sep - line), llen = n - hlen - 2;
        if (!valid_hash(line, hlen) || llen >= BASELINE_LABEL_MAX || memchr(sep + 2, '\0', llen))
            return BOOTLE_ERR_CORRUPT_DATA;
        if (out->count >= BASELINE_MAX) {
            out->truncated = true;
            break;
        }
        baseline_entry_t *e = &out->e[out->count++];
        memcpy(e->sha256, line, hlen);
        e->sha256[hlen] = '\0';
        memcpy(e->label, sep + 2, llen);
        e->label[llen] = '\0';
    }
    // The writer stops at BASELINE_MAX, so a full file may have lost entries: never treat it as complete.
    if (out->count == BASELINE_MAX) out->truncated = true;
    return BOOTLE_OK;
}

bootle_error_t baseline_load(const char *path, baseline_t *out) {
    if (!path || !out) return BOOTLE_ERR_INVALID_ARG;
    FILE *fp = fopen(path, "r");
    if (!fp) return BOOTLE_ERR_NOT_FOUND;
    size_t cap = (size_t)BASELINE_MAX * (BASELINE_LABEL_MAX + 68);
    char *buf = malloc(cap);
    if (!buf) {
        fclose(fp);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    size_t len = fread(buf, 1, cap, fp);
    bool err = ferror(fp);
    fclose(fp);
    bootle_error_t e = err ? BOOTLE_ERR_IO : baseline_parse(buf, len, out);
    free(buf);
    return e;
}

static const baseline_entry_t *find_linear(const baseline_t *b, const char *label) {
    for (int i = 0; i < b->count; i++)
        if (strcmp(b->e[i].label, label) == 0) return &b->e[i];
    return NULL;
}

static int cmp_entry_ptr(const void *a, const void *b) {
    const baseline_entry_t *ea = *(const baseline_entry_t *const *)a;
    const baseline_entry_t *eb = *(const baseline_entry_t *const *)b;
    int c = strcmp(ea->label, eb->label);
    if (c != 0) return c;
    return ea < eb ? -1 : (ea > eb ? 1 : 0);
}

static const baseline_entry_t *find_sorted(const baseline_entry_t *const *sorted, int count, const char *label) {
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(sorted[mid]->label, label) < 0) lo = mid + 1;
        else hi = mid;
    }
    return (lo < count && strcmp(sorted[lo]->label, label) == 0) ? sorted[lo] : NULL;
}

static const baseline_entry_t **sort_entries(const baseline_t *b) {
    if (b->count <= 0) return NULL;
    const baseline_entry_t **arr = malloc((size_t)b->count * sizeof(*arr));
    if (!arr) return NULL;
    for (int i = 0; i < b->count; i++) arr[i] = &b->e[i];
    qsort(arr, (size_t)b->count, sizeof(*arr), cmp_entry_ptr);
    return arr;
}

int baseline_compare(const baseline_t *old, const baseline_t *cur, FILE *fp) {
    if (!old || !cur) return 0;
    const baseline_entry_t **cur_idx = sort_entries(cur);
    const baseline_entry_t **old_idx = sort_entries(old);
    int diff = 0;
    for (int i = 0; i < old->count; i++) {
        const baseline_entry_t *c = cur_idx ? find_sorted(cur_idx, cur->count, old->e[i].label)
                                            : find_linear(cur, old->e[i].label);
        if (!c) {
            if (fp) fprintf(fp, "  missing  %s\n", old->e[i].label);
            diff++;
        } else if (strcmp(c->sha256, old->e[i].sha256) != 0) {
            if (fp) fprintf(fp, "  changed  %s\n", old->e[i].label);
            diff++;
        }
    }
    for (int i = 0; i < cur->count; i++) {
        const baseline_entry_t *o = old_idx ? find_sorted(old_idx, old->count, cur->e[i].label)
                                            : find_linear(old, cur->e[i].label);
        if (!o) {
            if (fp) fprintf(fp, "  new      %s\n", cur->e[i].label);
            diff++;
        }
    }
    free(cur_idx);
    free(old_idx);
    return diff;
}
