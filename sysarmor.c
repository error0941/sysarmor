#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define VERSION "1.0.0-DRAFT"
#define SYS_OPENAT 257
#define SYS_FCHMOD 91
#define SYS_CLOSE  3

#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_RED     "\033[31m"
#define CLR_GREEN   "\033[32m"
#define CLR_YELLOW  "\033[33m"
#define CLR_CYAN    "\033[36m"
#define CLR_GRAY    "\033[90m"

typedef struct {
    int dry_run;
    int check_only;
    int json_output;
    const char *config_path;
} Config;

typedef struct {
    uid_t expected_uid;
    gid_t expected_gid;
    int findings_count;
    int changes_count;
    int error_count;
} AuditStats;

static inline long raw_syscall3(long number, long arg1, long arg2, long arg3) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (number), "D" (arg1), "S" (arg2), "d" (arg3)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long raw_syscall4(long number, long arg1, long arg2, long arg3, long arg4) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (number), "D" (arg1), "S" (arg2), "d" (arg3), "r10" (arg4)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Kullanim: sudo %s [--dry-run] [--check] [--json] [--config dosya]\n",
            prog);
}

static int parse_args(int argc, char **argv, Config *cfg) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dry-run") == 0) {
            cfg->dry_run = 1;
        } else if (strcmp(argv[i], "--check") == 0) {
            cfg->check_only = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            cfg->json_output = 1;
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg->config_path = argv[++i];
        } else {
            print_usage(argv[0]);
            return -1;
        }
    }
    return 0;
}

static void record_audit_event(const char *path, mode_t before, mode_t after, int simulated) {
    FILE *logf = fopen("/var/log/sysarmor_audit.log", "a");
    if (!logf) {
        return;
    }
    fprintf(logf, "path=%s before=0%o after=0%o simulated=%d\n",
            path, (unsigned)(before & 07777), (unsigned)(after & 07777), simulated);
    fclose(logf);
}

static void check_ownership_and_bits(const char *path, const struct stat *st,
                                   const Config *cfg, int use_color, AuditStats *stats) {
    const char *c_yellow = use_color ? CLR_YELLOW : "";
    const char *c_reset  = use_color ? CLR_RESET : "";

    if (st->st_uid != stats->expected_uid || st->st_gid != stats->expected_gid) {
        stats->findings_count++;
        if (!cfg->json_output) {
            fprintf(stderr, "    %s[!] SAHIPLIK UYARISI:%s '%s' uid=%u gid=%u\n",
                    c_yellow, c_reset, path, (unsigned)st->st_uid, (unsigned)st->st_gid);
        }
    }

    if (st->st_mode & (S_ISUID | S_ISGID)) {
        stats->findings_count++;
        if (!cfg->json_output) {
            fprintf(stderr, "    %s[!] OZEL BIT:%s '%s' SUID/SGID aktif (0%o)\n",
                    c_yellow, c_reset, path, (unsigned)(st->st_mode & 07777));
        }
    }
}

static int apply_mode_hardening(int fd, const char *path, mode_t current_mode,
                                const Config *cfg, int use_color, AuditStats *stats) {
    const char *c_green  = use_color ? CLR_GREEN : "";
    const char *c_yellow = use_color ? CLR_YELLOW : "";
    const char *c_red    = use_color ? CLR_RED : "";
    const char *c_reset  = use_color ? CLR_RESET : "";

    mode_t secured_mode = current_mode & (mode_t)~S_IWOTH;
    int simulated = (cfg->dry_run || cfg->check_only) ? 1 : 0;
    stats->findings_count++;

    if (simulated) {
        if (!cfg->json_output) {
            printf("    %s[DRY-RUN]%s '%s': 0%o -> 0%o\n",
                   c_yellow, c_reset, path,
                   (unsigned)(current_mode & 07777), (unsigned)(secured_mode & 07777));
        }
        record_audit_event(path, current_mode, secured_mode, 1);
        return 0;
    }

    long rc = raw_syscall3(SYS_FCHMOD, fd, (long)secured_mode, 0);
    if (rc == 0) {
        stats->changes_count++;
        if (!cfg->json_output) {
            printf("    %s[+] BASARILI:%s '%s' izinleri sikilastirildi (0%o -> 0%o).\n",
                   c_green, c_reset, path,
                   (unsigned)(current_mode & 07777), (unsigned)(secured_mode & 07777));
        }
        record_audit_event(path, current_mode, secured_mode, 0);
        return 0;
    }

    errno = (int)(-rc);
    stats->error_count++;
    if (!cfg->json_output) {
        fprintf(stderr, "    %s[-] fchmod hatasi:%s %s\n", c_red, c_reset, strerror(errno));
    }
    return -1;
}

static void audit_and_harden_file(const char *path, const Config *cfg,
                                  int use_color, AuditStats *stats) {
    const char *c_cyan   = use_color ? CLR_CYAN : "";
    const char *c_green  = use_color ? CLR_GREEN : "";
    const char *c_yellow = use_color ? CLR_YELLOW : "";
    const char *c_red    = use_color ? CLR_RED : "";
    const char *c_gray   = use_color ? CLR_GRAY : "";
    const char *c_reset  = use_color ? CLR_RESET : "";

    long fd_ret = raw_syscall4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd_ret < 0) {
        errno = (int)(-fd_ret);
        stats->error_count++;
        if (!cfg->json_output) {
            if (errno == ELOOP) {
                fprintf(stderr, "%s[-] GUVENLIK UYARISI:%s '%s' sembolik bag tuzagi barindiriyor (ELOOP)!\n",
                        c_red, c_reset, path);
            } else {
                fprintf(stderr, "%s[-] openat hatasi:%s '%s' (%s)\n",
                        c_red, c_reset, path, strerror(errno));
            }
        }
        return;
    }
    int fd = (int)fd_ret;

    struct stat st;
    if (fstat(fd, &st) < 0) {
        stats->error_count++;
        if (!cfg->json_output) {
            fprintf(stderr, "%s[-] fstat hatasi:%s '%s' (%s)\n",
                    c_red, c_reset, path, strerror(errno));
        }
        raw_syscall3(SYS_CLOSE, fd, 0, 0);
        return;
    }

    if (S_ISREG(st.st_mode)) {
        if (!cfg->json_output) {
            printf("%s[*] Inceleniyor:%s %s\n", c_cyan, c_reset, path);
        }
        check_ownership_and_bits(path, &st, cfg, use_color, stats);

        if (st.st_mode & S_IWOTH) {
            if (!cfg->json_output) {
                fprintf(stderr, "    %s[!] KRITIK ZAFIYET:%s '%s' herkes tarafindan yazilabilir (World-Writable)!\n",
                        c_red, c_reset, path);
            }
            apply_mode_hardening(fd, path, st.st_mode, cfg, use_color, stats);
        } else if (!cfg->json_output) {
            printf("    %s[guvenli]%s Izinler standartlara uygun.\n", c_green, c_reset);
        }
    } else if (!cfg->json_output) {
        printf("%s[-] Atlandi:%s '%s' standart bir dosya degil.\n", c_gray, c_reset, path);
    }

    raw_syscall3(SYS_CLOSE, fd, 0, 0);
}

static int load_targets_from_file(const char *path, char ***out_targets, size_t *out_count) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror("[-] config acilamadi");
        return -1;
    }

    char line[4096];
    size_t cap = 8, count = 0;
    char **list = calloc(cap, sizeof(char *));
    if (!list) {
        fclose(fp);
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (count == cap) {
            cap *= 2;
            char **tmp = realloc(list, cap * sizeof(char *));
            if (!tmp) {
                for (size_t i = 0; i < count; i++) {
                    free(list[i]);
                }
                free(list);
                fclose(fp);
                return -1;
            }
            list = tmp;
        }
        list[count] = strdup(line);
        if (!list[count]) {
            for (size_t i = 0; i < count; i++) {
                free(list[i]);
            }
            free(list);
            fclose(fp);
            return -1;
        }
        count++;
    }

    fclose(fp);
    *out_targets = list;
    *out_count = count;
    return 0;
}

static void free_targets(char **targets, size_t count) {
    if (!targets) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(targets[i]);
    }
    free(targets);
}

static void print_banner(int use_color, const Config *cfg) {
    const char *c_cyan  = use_color ? CLR_CYAN CLR_BOLD : "";
    const char *c_gray  = use_color ? CLR_GRAY : "";
    const char *c_reset = use_color ? CLR_RESET : "";

    const char *mode = cfg->check_only ? "CHECK" : (cfg->dry_run ? "DRY-RUN" : "ENFORCE");

    printf("%s┌────────────────────────────────────────────────────────┐%s\n", c_cyan, c_reset);
    printf("%s│%s  SYSARMOR  %s│%s  Linux Sistem Sikilastirma ve Denetim     %s│%s\n",
           c_cyan, c_reset, c_gray, c_reset, c_cyan, c_reset);
    printf("%s│%s  Surum: %-14s  Mod: %-20s %s│%s\n",
           c_cyan, c_reset, VERSION, mode, c_cyan, c_reset);
    printf("%s└────────────────────────────────────────────────────────┘%s\n", c_cyan, c_reset);
}

static void print_summary(const AuditStats *stats, int use_color) {
    const char *c_cyan   = use_color ? CLR_CYAN CLR_BOLD : "";
    const char *c_green  = use_color ? CLR_GREEN : "";
    const char *c_yellow = use_color ? CLR_YELLOW : "";
    const char *c_red    = use_color ? CLR_RED : "";
    const char *c_reset  = use_color ? CLR_RESET : "";

    printf("%s┌──────────────────── DENETIM OZETI ─────────────────────┐%s\n", c_cyan, c_reset);
    printf("%s│%s  Bulgu     : %s%-4d%s                                     %s│%s\n",
           c_cyan, c_reset,
           (stats->findings_count > 0 ? c_yellow : c_green),
           stats->findings_count, c_reset, c_cyan, c_reset);
    printf("%s│%s  Degisiklik: %s%-4d%s                                     %s│%s\n",
           c_cyan, c_reset, c_green, stats->changes_count, c_reset, c_cyan, c_reset);
    printf("%s│%s  Hata      : %s%-4d%s                                     %s│%s\n",
           c_cyan, c_reset,
           (stats->error_count > 0 ? c_red : c_green),
           stats->error_count, c_reset, c_cyan, c_reset);
    printf("%s└────────────────────────────────────────────────────────┘%s\n", c_cyan, c_reset);
}

int main(int argc, char *argv[]) {
    if (geteuid() != 0) {
        fprintf(stderr, "[!] HATA: Bu program sistem duzeyinde sikilastirma yapmak icin root (sudo) yetkisi gerektirir!\n");
        fprintf(stderr, "[!] Kullanim: sudo %s\n", argv[0]);
        return 1;
    }

    Config cfg = {0};
    if (parse_args(argc, argv, &cfg) != 0) {
        return 1;
    }

    AuditStats stats = {
        .expected_uid = 0,
        .expected_gid = 0,
        .findings_count = 0,
        .changes_count = 0,
        .error_count = 0
    };

    const char *default_targets[] = {
        "/etc/passwd",
        "/etc/group",
        "/etc/crontab"
    };

    char **loaded_targets = NULL;
    size_t loaded_count = 0;

    int use_color = isatty(STDOUT_FILENO) && !cfg.json_output;

    if (!cfg.json_output) {
        print_banner(use_color, &cfg);
    }

    if (cfg.config_path) {
        if (load_targets_from_file(cfg.config_path, &loaded_targets, &loaded_count) != 0) {
            return 1;
        }
        for (size_t i = 0; i < loaded_count; i++) {
            audit_and_harden_file(loaded_targets[i], &cfg, use_color, &stats);
        }
        free_targets(loaded_targets, loaded_count);
    } else {
        size_t n = sizeof(default_targets) / sizeof(default_targets[0]);
        for (size_t i = 0; i < n; i++) {
            audit_and_harden_file(default_targets[i], &cfg, use_color, &stats);
        }
    }

    if (cfg.json_output) {
        printf("{\"findings\":%d,\"changes\":%d,\"errors\":%d}\n",
               stats.findings_count, stats.changes_count, stats.error_count);
    } else {
        print_summary(&stats, use_color);
    }

    if (cfg.check_only && stats.findings_count > 0) {
        return 2;
    }
    return (stats.error_count > 0) ? 1 : 0;
}
