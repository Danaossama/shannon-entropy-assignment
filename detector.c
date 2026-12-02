#define _POSIX_C_SOURCE 200809L
#include "detector.h"

#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024 * 1024)

/* H = -sum(p * log2(p)) over the 256 possible byte values */
double shannon_entropy(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)len;
        h -= p * log2(p);
    }

    if (h < 0.0) h = 0.0;
    if (h > 8.0) h = 8.0;
    return h + 0.0; /* turns -0.0 into 0.0 */
}

int looks_encrypted(const char *path, double threshold) {
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fail on symlinks. O_NONBLOCK: don't hang on FIFOs. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + total, SAMPLE_SIZE - total);
        if (n < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    int result = 0;
    if (total > 0)
        result = (shannon_entropy(buf, total) >= threshold) ? 1 : 0;

    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max) {
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t dlen = strlen(dir);
    int need_slash = (dlen > 0 && dir[dlen - 1] != '/');
    size_t count = 0;
    struct dirent *e;

    while (count < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t nlen = strlen(e->d_name);
        char *full = malloc(dlen + 1 + nlen + 1);
        if (full == NULL)
            break;
        size_t pos = dlen;
        memcpy(full, dir, dlen);
        if (need_slash)
            full[pos++] = '/';
        memcpy(full + pos, e->d_name, nlen + 1);

        if (looks_encrypted(full, threshold) == 1)
            flagged[count++] = full;
        else
            free(full);
    }

    closedir(d);
    return count;
}
