include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#define VERSION "1.0.0-PROD"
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
} AuditStats;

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
// 3 argümanlı sistem çağrıları için Assembly bloğu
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

// 4 argümanlı sistem çağrıları için eksik olan ve eklenmesi gereken Assembly bloğu (x86_64 için 4. argüman r10 register'ına alınır)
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
static void check_ownership_and_bits(const char *path, const struct stat *st, AuditStats *stats) {
    if (st->st_uid != stats->expected_uid || st->st_gid != stats->expected_gid) {
        stats->findings_count++;
        fprintf(stderr, "    [!] SAHIPLIK UYARISI: '%s' uid=%u gid=%u\n",
                path, (unsigned)st->st_uid, (unsigned)st->st_gid);
    }

    if (st->st_mode & (S_ISUID | S_ISGID)) {
        stats->findings_count++;
        fprintf(stderr, "    [!] OZEL BIT: '%s' SUID/SGID aktif (0%o)\n",
                path, st->st_mode & 07777);
    }
}

static int apply_mode_hardening(int fd, const char *path, mode_t current_mode,
                                const Config *cfg, AuditStats *stats) {
    mode_t secured_mode = current_mode & ~S_IWOTH;
    stats->findings_count++;

    if (cfg->dry_run || cfg->check_only) {
        printf("    [DRY-RUN] '%s': 0%o -> 0%o\n", path, current_mode & 07777, secured_mode & 07777);
        return 0;
    }

    long rc = raw_syscall3(91, fd, secured_mode, 0);
    if (rc == 0) {
        stats->changes_count++;
        printf("    [+] BASARILI: '%s' izinleri sikilastirildi (0%o -> 0%o).\n",
               path, current_mode & 07777, secured_mode & 07777);
        return 0;
    }

    errno = (int)(-rc);
    perror("    [-] fchmod hatasi");
    return -1;
}
// Kritik dosya izinlerini denetleyen ve açık kapatan endüstriyel fonksiyon
void audit_and_harden_file(const char *path) {
    // O_NOFOLLOW: Symlink (sembolik bağ) tuzaklarına karşı koruma sağlar.
    int fd = (int)raw_syscall4(257, -100, (long)path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd < 0) {
        if (errno == ELOOP) {
            fprintf(stderr, "[-] GÜVENLİK UYARISI: '%s' bir sembolik bağ tuzağı barındırıyor (ELOOP)!\n", path);
        }
        return;
    }

    struct stat st;
    // fstat ile dosya tanımlayıcısı üzerinden okuma yaparak yarış durumlarını (TOCTOU) engelliyoruz
    if (fstat(fd, &st) < 0) {
        perror("[-] fstat hatası");
        raw_syscall3(3, fd, 0, 0);
        return;
    }

    // Yalnızca normal dosyaları işleme al
    if (S_ISREG(st.st_mode)) {
        printf("[*] İnceleniyor: %s\n", path);

        // Zafiyet Tespiti: World-Writable (Diğer kullanıcıların yazma izni var mı?)
        if (st.st_mode & S_IWOTH) {
            fprintf(stderr, "    [!] KRİTİK ZAFİYET: '%s' herkes tarafından yazılabilir (World-Writable)!\n", path);

            // Güvenli izin maskesi: Others write (S_IWOTH) iznini kaldır
            mode_t secured_mode = st.st_mode & ~S_IWOTH;

            // fchmod ile doğrudan dosya tanımlayıcısı üzerinden güvenli sıkılaştırma (== 0 kontrolü düzeltilmiş haliyle)
            if (raw_syscall3(91, fd, secured_mode, 0) == 0) {
                printf("    [+] BAŞARILI: '%s' güvenli duruma getirildi (İzinler sıkılaştırıldı).\n", path);
            } else {
                perror("    [-] fchmod hatası");
            }
        } else {
            printf("    [güvenli] İzinler standartlara uygun.\n");
        }
    } else {
        printf("[-] Atlandı: '%s' standart bir dosya değil.\n", path);
    }

    close(fd);
}
static void record_audit_event(const char *path, mode_t before, mode_t after, int dry_run) {
    FILE *logf = fopen("/var/log/sysarmor_audit.log", "a");
    if (!logf) {
        return;
    }
    fprintf(logf, "path=%s before=0%o after=0%o dry_run=%d\n",
            path, before & 07777, after & 07777, dry_run);
    fclose(logf);
}

static int load_targets_from_file(const char *path, const char ***out_targets, size_t *out_count) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror("[-] config acilamadi");
        return -1;
    }

    char line[4096];
    size_t cap = 8, count = 0;
    const char **list = calloc(cap, sizeof(char *));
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
            const char **tmp = realloc(list, cap * sizeof(char *));
            if (!tmp) {
                fclose(fp);
                return -1;
            }
            list = tmp;
        }
        list[count++] = strdup(line);
    }

    fclose(fp);
    *out_targets = list;
    *out_count = count;
    return 0;
}
int main(int argc, char *argv[]) {
    // Root yetkisi kontrolü (Sistem dosyalarını değiştirmek için zorunludur)
    if (getuid() != 0) {
        Config cfg = {0};
    if (parse_args(argc, argv, &cfg) != 0) {
        return 1;
    }
        fprintf(stderr, "[!] HATA: Bu program sistem düzeyinde sıkılaştırma yapmak için root (sudo) yetkisi gerektirir!\n");
        fprintf(stderr, "[!] Kullanım: sudo %s\n", argv[0]);
        return 1;
    }

    printf("========================================================\n");
    printf("     SYSARMOR: Endüstriyel Linux Sıkılaştırma Motoru     \n");
    printf("     Sürüm: %s                                          \n", VERSION);
    printf("========================================================\n");

    // Denetlenecek ve sıkılaştırılacak kritik sistem dosyaları kuyruğu
    const char *critical_targets[] = {
        "/etc/passwd",
        "/etc/group",
        "/etc/crontab",
        NULL
    };

    for (int i = 0; critical_targets[i] != NULL; i++) {
        audit_and_harden_file(critical_targets[i]);
    }

    printf("========================================================\n");
    printf("[+] Denetim ve sıkılaştırma döngüsü başarıyla tamamlandı.\n");

    return 0;
}
