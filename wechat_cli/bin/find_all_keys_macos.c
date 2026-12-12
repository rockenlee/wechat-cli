/*
 * find_all_keys_macos.c - macOS WeChat 4.x memory key scanner
 *
 * Scans WeChat process memory (or a binary file via --scan-file) for:
 *   1. Plaintext x'<64hex_key><32hex_salt>' and x'<64hex_key>' literals
 *   2. WeChat 4.1+/4.2.x WCDB.Config.Cipher 32-byte XOR-obfuscated literals
 *   3. Raw 32-byte binary keys adjacent to known 16-byte DB salts
 *
 * Build:
 *   clang -arch arm64 -O2 -Wall -Wextra -o find_all_keys_macos.arm64 find_all_keys_macos.c
 *
 * Usage:
 *   sudo ./find_all_keys_macos.arm64 [--db-dir <path>] [--candidates-out <path>] [--pid <pid>] [--scan-file <path>] [pid]
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_DBS 256
#define MAX_PAIRS 512
#define MAX_CANDIDATES 2048
#define KEY_SIZE 32
#define SALT_SIZE 16
#define HEX_KEY_LEN 64
#define HEX_SALT_LEN 32
#define HEX_PAIR_LEN 96
#define PAIR_PATTERN_LEN 99   /* x' + 96 hex + ' */
#define KEY_PATTERN_LEN 67    /* x' + 64 hex + ' */
#define CHUNK_SIZE (2 * 1024 * 1024)
#define OVERLAP_SIZE 128

static const unsigned char WCDB_CIPHER_XOR_MASK[32] = {
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00,
    0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
    0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48,
    0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24
};

typedef struct {
    char key_hex[HEX_KEY_LEN + 1];
    char salt_hex[HEX_SALT_LEN + 1];
} pair_entry_t;

static char g_db_salts_hex[MAX_DBS][HEX_SALT_LEN + 1];
static char g_db_names[MAX_DBS][512];
static int g_db_count = 0;

static unsigned char g_unique_salts[MAX_DBS][SALT_SIZE];
static int g_unique_salt_count = 0;

static pair_entry_t g_pairs[MAX_PAIRS];
static int g_pair_count = 0;

static char g_candidates[MAX_CANDIDATES][HEX_KEY_LEN + 1];
static int g_candidate_count = 0;

static const char *g_base_db_dir = NULL;

static int is_hex_byte(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static char to_lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'F') {
        return (char)(c + 32);
    }
    return (char)c;
}

static void add_unique_salt_bytes(const unsigned char raw_salt[SALT_SIZE]) {
    for (int i = 0; i < g_unique_salt_count; i++) {
        if (memcmp(g_unique_salts[i], raw_salt, SALT_SIZE) == 0) {
            return;
        }
    }
    if (g_unique_salt_count < MAX_DBS) {
        memcpy(g_unique_salts[g_unique_salt_count], raw_salt, SALT_SIZE);
        g_unique_salt_count++;
    }
}

static void add_pair(const char *key_hex, const char *salt_hex) {
    for (int i = 0; i < g_pair_count; i++) {
        if (strcmp(g_pairs[i].key_hex, key_hex) == 0 &&
            strcmp(g_pairs[i].salt_hex, salt_hex) == 0) {
            return;
        }
    }
    if (g_pair_count < MAX_PAIRS) {
        memcpy(g_pairs[g_pair_count].key_hex, key_hex, HEX_KEY_LEN + 1);
        memcpy(g_pairs[g_pair_count].salt_hex, salt_hex, HEX_SALT_LEN + 1);
        g_pair_count++;
    }
}

static void add_candidate(const char *key_hex) {
    for (int i = 0; i < g_candidate_count; i++) {
        if (strcmp(g_candidates[i], key_hex) == 0) {
            return;
        }
    }
    if (g_candidate_count < MAX_CANDIDATES) {
        memcpy(g_candidates[g_candidate_count], key_hex, HEX_KEY_LEN + 1);
        g_candidate_count++;
    }
}

static int has_sufficient_entropy(const unsigned char *buf) {
    unsigned char seen[256];
    memset(seen, 0, sizeof(seen));
    int distinct = 0;
    for (int i = 0; i < KEY_SIZE; i++) {
        if (!seen[buf[i]]) {
            seen[buf[i]] = 1;
            distinct++;
            if (distinct >= 12) {
                return 1;
            }
        }
    }
    return 0;
}

static void add_raw_candidate_bytes(const unsigned char *raw) {
    if (!has_sufficient_entropy(raw)) {
        return;
    }
    char hex[HEX_KEY_LEN + 1];
    static const char HEX_DIGITS[] = "0123456789abcdef";
    for (int i = 0; i < KEY_SIZE; i++) {
        hex[i * 2] = HEX_DIGITS[(raw[i] >> 4) & 0x0f];
        hex[i * 2 + 1] = HEX_DIGITS[raw[i] & 0x0f];
    }
    hex[HEX_KEY_LEN] = '\0';
    add_candidate(hex);
}

static int read_db_salt(const char *path, char *salt_hex_out, unsigned char *salt_raw_out) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size < 4096) {
        fclose(f);
        return -1;
    }
    unsigned char header[SALT_SIZE];
    if (fread(header, 1, SALT_SIZE, f) != SALT_SIZE) {
        fclose(f);
        return -1;
    }
    fclose(f);
    if (memcmp(header, "SQLite format 3", 15) == 0) {
        return -1;
    }
    memcpy(salt_raw_out, header, SALT_SIZE);
    for (int i = 0; i < SALT_SIZE; i++) {
        sprintf(salt_hex_out + i * 2, "%02x", header[i]);
    }
    salt_hex_out[HEX_SALT_LEN] = '\0';
    return 0;
}

static int nftw_collect_db(const char *fpath, const struct stat *sb,
                           int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag != FTW_F) {
        return 0;
    }
    size_t len = strlen(fpath);
    if (len < 3 || strcmp(fpath + len - 3, ".db") != 0) {
        return 0;
    }
    if (g_db_count >= MAX_DBS) {
        return 0;
    }

    char salt_hex[HEX_SALT_LEN + 1];
    unsigned char salt_raw[SALT_SIZE];
    if (read_db_salt(fpath, salt_hex, salt_raw) != 0) {
        return 0;
    }

    const char *rel = NULL;
    if (g_base_db_dir != NULL) {
        size_t base_len = strlen(g_base_db_dir);
        if (strncmp(fpath, g_base_db_dir, base_len) == 0) {
            rel = fpath + base_len;
            while (*rel == '/') {
                rel++;
            }
        }
    }
    if (!rel || *rel == '\0') {
        rel = strstr(fpath, "db_storage/");
        if (rel) {
            rel += strlen("db_storage/");
        } else {
            rel = strrchr(fpath, '/');
            rel = rel ? rel + 1 : fpath;
        }
    }

    memcpy(g_db_salts_hex[g_db_count], salt_hex, HEX_SALT_LEN + 1);
    strncpy(g_db_names[g_db_count], rel, sizeof(g_db_names[g_db_count]) - 1);
    g_db_names[g_db_count][sizeof(g_db_names[g_db_count]) - 1] = '\0';
    add_unique_salt_bytes(salt_raw);
    printf("  %s (salt=%s)\n", g_db_names[g_db_count], salt_hex);
    g_db_count++;
    return 0;
}

static pid_t find_wechat_pid(void) {
    FILE *fp = popen("pgrep -x WeChat", "r");
    if (!fp) {
        return -1;
    }
    char buf[64];
    pid_t pid = -1;
    if (fgets(buf, sizeof(buf), fp)) {
        pid = (pid_t)atoi(buf);
    }
    pclose(fp);
    return pid;
}

static int try_decode_hex_literal(const unsigned char *buf, size_t hex_len, int xor_masked,
                                  char *out_hex) {
    for (size_t j = 0; j < hex_len; j++) {
        unsigned char m = xor_masked ? WCDB_CIPHER_XOR_MASK[(2 + j) % 32] : 0;
        unsigned char c = buf[2 + j] ^ m;
        if (!is_hex_byte(c)) {
            return 0;
        }
        out_hex[j] = to_lower_ascii(c);
    }
    out_hex[hex_len] = '\0';
    return 1;
}

static void scan_buffer(const unsigned char *buf, size_t len) {
    if (!buf || len < KEY_PATTERN_LEN) {
        return;
    }

    const unsigned char xor_x_lower = (unsigned char)('x' ^ WCDB_CIPHER_XOR_MASK[0]);
    const unsigned char xor_x_upper = (unsigned char)('X' ^ WCDB_CIPHER_XOR_MASK[0]);
    const unsigned char xor_quote_1 = (unsigned char)('\'' ^ WCDB_CIPHER_XOR_MASK[1]);
    const unsigned char xor_quote_98 = (unsigned char)('\'' ^ WCDB_CIPHER_XOR_MASK[(PAIR_PATTERN_LEN - 1) % 32]);
    const unsigned char xor_quote_66 = (unsigned char)('\'' ^ WCDB_CIPHER_XOR_MASK[(KEY_PATTERN_LEN - 1) % 32]);

    for (size_t i = 0; i + KEY_PATTERN_LEN <= len; i++) {
        unsigned char b0 = buf[i];
        unsigned char b1 = buf[i + 1];

        /* Plaintext x'<96hex>' / x'<64hex>' */
        if ((b0 == 'x' || b0 == 'X') && b1 == '\'') {
            if (i + PAIR_PATTERN_LEN <= len && buf[i + PAIR_PATTERN_LEN - 1] == '\'') {
                char full[HEX_PAIR_LEN + 1];
                if (try_decode_hex_literal(buf + i, HEX_PAIR_LEN, 0, full)) {
                    char key_hex[HEX_KEY_LEN + 1];
                    char salt_hex[HEX_SALT_LEN + 1];
                    memcpy(key_hex, full, HEX_KEY_LEN);
                    key_hex[HEX_KEY_LEN] = '\0';
                    memcpy(salt_hex, full + HEX_KEY_LEN, HEX_SALT_LEN + 1);
                    add_pair(key_hex, salt_hex);
                    i += PAIR_PATTERN_LEN - 1;
                    continue;
                }
            }
            if (buf[i + KEY_PATTERN_LEN - 1] == '\'') {
                char key_hex[HEX_KEY_LEN + 1];
                if (try_decode_hex_literal(buf + i, HEX_KEY_LEN, 0, key_hex)) {
                    add_candidate(key_hex);
                    i += KEY_PATTERN_LEN - 1;
                    continue;
                }
            }
        }

        /* WCDB 4.1+/4.2.x XOR-obfuscated x'<96hex>' / x'<64hex>' */
        if ((b0 == xor_x_lower || b0 == xor_x_upper) && b1 == xor_quote_1) {
            if (i + PAIR_PATTERN_LEN <= len && buf[i + PAIR_PATTERN_LEN - 1] == xor_quote_98) {
                char full[HEX_PAIR_LEN + 1];
                if (try_decode_hex_literal(buf + i, HEX_PAIR_LEN, 1, full)) {
                    char key_hex[HEX_KEY_LEN + 1];
                    char salt_hex[HEX_SALT_LEN + 1];
                    memcpy(key_hex, full, HEX_KEY_LEN);
                    key_hex[HEX_KEY_LEN] = '\0';
                    memcpy(salt_hex, full + HEX_KEY_LEN, HEX_SALT_LEN + 1);
                    add_pair(key_hex, salt_hex);
                    i += PAIR_PATTERN_LEN - 1;
                    continue;
                }
            }
            if (buf[i + KEY_PATTERN_LEN - 1] == xor_quote_66) {
                char key_hex[HEX_KEY_LEN + 1];
                if (try_decode_hex_literal(buf + i, HEX_KEY_LEN, 1, key_hex)) {
                    add_candidate(key_hex);
                    i += KEY_PATTERN_LEN - 1;
                    continue;
                }
            }
        }
    }

    /* Salt-adjacent raw 32-byte binary key scan */
    if (g_unique_salt_count == 0 || len < 48) {
        return;
    }

    static const size_t BEFORE_OFFSETS[3] = {32, 40, 48};
    static const size_t AFTER_OFFSETS[3] = {0, 8, 16};

    for (int s = 0; s < g_unique_salt_count; s++) {
        size_t pos = 0;
        while (pos + SALT_SIZE <= len) {
            const unsigned char *hit = (const unsigned char *)memmem(
                buf + pos, len - pos, g_unique_salts[s], SALT_SIZE);
            if (!hit) {
                break;
            }
            size_t idx = (size_t)(hit - buf);
            for (int k = 0; k < 3; k++) {
                size_t off = BEFORE_OFFSETS[k];
                if (idx >= off) {
                    add_raw_candidate_bytes(buf + idx - off);
                }
            }
            for (int k = 0; k < 3; k++) {
                size_t kstart = idx + SALT_SIZE + AFTER_OFFSETS[k];
                if (kstart + KEY_SIZE <= len) {
                    add_raw_candidate_bytes(buf + kstart);
                }
            }
            pos = idx + 1;
        }
    }
}

static FILE *fopen_secure(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return NULL;
    }
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        return NULL;
    }
    return fp;
}

static int write_candidates_json(const char *path) {
    FILE *fp = fopen_secure(path);
    if (!fp) {
        fprintf(stderr, "Failed to open candidates output %s: %s\n", path, strerror(errno));
        return -1;
    }
    fprintf(fp, "{\n  \"pairs\": [\n");
    for (int i = 0; i < g_pair_count; i++) {
        fprintf(fp, "    {\"enc_key\": \"%s\", \"salt\": \"%s\"}%s\n",
                g_pairs[i].key_hex,
                g_pairs[i].salt_hex,
                (i + 1 < g_pair_count) ? "," : "");
    }
    fprintf(fp, "  ],\n  \"candidates\": [\n");
    for (int i = 0; i < g_candidate_count; i++) {
        fprintf(fp, "    \"%s\"%s\n",
                g_candidates[i],
                (i + 1 < g_candidate_count) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);
    return 0;
}

static int write_legacy_all_keys_json(const char *path) {
    FILE *fp = fopen_secure(path);
    if (!fp) {
        return -1;
    }
    fprintf(fp, "{\n");
    int first = 1;
    for (int i = 0; i < g_pair_count; i++) {
        const char *db = NULL;
        for (int j = 0; j < g_db_count; j++) {
            if (strcmp(g_pairs[i].salt_hex, g_db_salts_hex[j]) == 0) {
                db = g_db_names[j];
                break;
            }
        }
        if (!db) {
            continue;
        }
        fprintf(fp, "%s  \"%s\": {\"enc_key\": \"%s\", \"salt\": \"%s\"}",
                first ? "" : ",\n", db, g_pairs[i].key_hex, g_pairs[i].salt_hex);
        first = 0;
    }
    fprintf(fp, "\n}\n");
    fclose(fp);
    return 0;
}

static int scan_binary_file(const char *file_path, size_t *total_scanned_out) {
    FILE *f = fopen(file_path, "rb");
    if (!f) {
        fprintf(stderr, "Failed to open scan file %s: %s\n", file_path, strerror(errno));
        return -1;
    }
    unsigned char *buf = (unsigned char *)malloc(CHUNK_SIZE + OVERLAP_SIZE);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t carry = 0;
    size_t total = 0;
    while (1) {
        size_t n = fread(buf + carry, 1, CHUNK_SIZE, f);
        if (n == 0) {
            break;
        }
        total += n;
        size_t avail = carry + n;
        scan_buffer(buf, avail);
        if (avail > OVERLAP_SIZE) {
            memmove(buf, buf + avail - OVERLAP_SIZE, OVERLAP_SIZE);
            carry = OVERLAP_SIZE;
        } else {
            carry = avail;
        }
    }
    free(buf);
    fclose(f);
    *total_scanned_out = total;
    return 0;
}

static int scan_process_memory(pid_t pid, size_t *total_scanned_out, int *region_count_out) {
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_for_pid failed: %d\n", kr);
        fprintf(stderr, "Make sure running as root or target allows debugging\n");
        return -1;
    }
    printf("Got task port: %u\n", task);

    size_t total_scanned = 0;
    int region_count = 0;
    mach_vm_address_t addr = 0;

    while (1) {
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj_name = MACH_PORT_NULL;

        kr = mach_vm_region(task, &addr, &size, VM_REGION_BASIC_INFO_64,
                            (vm_region_info_t)&info, &info_count, &obj_name);
        if (kr != KERN_SUCCESS) {
            break;
        }
        if (size == 0) {
            if (addr == UINT64_MAX) {
                break;
            }
            addr += 1;
            continue;
        }

        int readable = (info.protection & VM_PROT_READ) != 0;
        int writable = (info.protection & VM_PROT_WRITE) != 0;
        int scan_it = readable && (writable || size <= (64ULL * 1024 * 1024)) &&
                      size < (512ULL * 1024 * 1024);

        if (scan_it) {
            region_count++;
            mach_vm_address_t end = addr + size;
            mach_vm_address_t ca = addr;
            while (ca < end) {
                mach_vm_size_t remaining = end - ca;
                mach_vm_size_t cs = remaining > CHUNK_SIZE ? CHUNK_SIZE : remaining;

                vm_offset_t data = 0;
                mach_msg_type_number_t dc = 0;
                kr = mach_vm_read(task, ca, cs, &data, &dc);
                if (kr == KERN_SUCCESS && dc > 0) {
                    const unsigned char *buf = (const unsigned char *)data;
                    total_scanned += dc;
                    scan_buffer(buf, (size_t)dc);
                    mach_vm_deallocate(mach_task_self(), data, dc);
                }

                if (ca + cs >= end) {
                    break;
                }
                if (cs > OVERLAP_SIZE) {
                    ca += cs - OVERLAP_SIZE;
                } else {
                    ca += cs;
                }
            }
        }

        if (UINT64_MAX - addr < size) {
            break;
        }
        addr += size;
    }

    *total_scanned_out = total_scanned;
    *region_count_out = region_count;
    return 0;
}

static const char *resolve_real_home(void) {
    const char *home = getenv("HOME");
    const char *sudo_user = getenv("SUDO_USER");
    if (sudo_user) {
        struct passwd *pw = getpwnam(sudo_user);
        if (pw && pw->pw_dir) {
            home = pw->pw_dir;
        }
    }
    return home ? home : "/tmp";
}

int main(int argc, char *argv[]) {
    const char *db_dir = NULL;
    const char *candidates_out = NULL;
    const char *scan_file = NULL;
    pid_t pid = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--db-dir") == 0 && i + 1 < argc) {
            db_dir = argv[++i];
        } else if (strcmp(argv[i], "--candidates-out") == 0 && i + 1 < argc) {
            candidates_out = argv[++i];
        } else if (strcmp(argv[i], "--scan-file") == 0 && i + 1 < argc) {
            scan_file = argv[++i];
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            pid = (pid_t)atoi(argv[++i]);
        } else if (argv[i][0] != '-') {
            pid = (pid_t)atoi(argv[i]);
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    printf("============================================================\n");
    printf("  macOS WeChat 4.x Memory Key Scanner (C arm64)\n");
    printf("============================================================\n");

    printf("\nScanning for DB files...\n");
    if (db_dir != NULL) {
        g_base_db_dir = db_dir;
        struct stat st;
        if (stat(db_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            nftw(db_dir, nftw_collect_db, 20, FTW_PHYS);
        }
    } else {
        const char *home = resolve_real_home();
        char db_base_dir[512];
        snprintf(db_base_dir, sizeof(db_base_dir),
                 "%s/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files",
                 home);
        DIR *xdir = opendir(db_base_dir);
        if (xdir) {
            struct dirent *ent;
            while ((ent = readdir(xdir)) != NULL) {
                if (ent->d_name[0] == '.') {
                    continue;
                }
                char storage_path[768];
                snprintf(storage_path, sizeof(storage_path),
                         "%s/%s/db_storage", db_base_dir, ent->d_name);
                struct stat st;
                if (stat(storage_path, &st) == 0 && S_ISDIR(st.st_mode)) {
                    g_base_db_dir = storage_path;
                    nftw(storage_path, nftw_collect_db, 20, FTW_PHYS);
                }
            }
            closedir(xdir);
        }
    }
    printf("Found %d encrypted DBs (%d unique salts)\n", g_db_count, g_unique_salt_count);

    size_t total_scanned = 0;
    int region_count = 0;

    if (scan_file != NULL) {
        if (scan_binary_file(scan_file, &total_scanned) != 0) {
            return 1;
        }
    } else {
        if (pid <= 0) {
            pid = find_wechat_pid();
        }
        if (pid <= 0) {
            fprintf(stderr, "WeChat not running or invalid PID\n");
            return 1;
        }
        printf("WeChat PID: %d\n", pid);
        if (scan_process_memory(pid, &total_scanned, &region_count) != 0) {
            return 1;
        }
    }

    printf("\nScan complete: %zuMB scanned, %d regions, %d pairs, %d candidates\n",
           total_scanned / 1024 / 1024, region_count, g_pair_count, g_candidate_count);

    if (candidates_out != NULL) {
        if (write_candidates_json(candidates_out) != 0) {
            return 1;
        }
        printf("Saved candidates to %s\n", candidates_out);
    } else {
        if (write_legacy_all_keys_json("all_keys.json") == 0) {
            printf("Saved matched keys to all_keys.json\n");
        }
    }

    return 0;
}
