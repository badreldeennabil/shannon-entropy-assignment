#include "detector.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_FILE_SIZE (1024 * 1024)

/* Calculate Shannon entropy (bits per byte, range [0.0, 8.0]) */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;
    double dlen = (double)len;

    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;

        double p = (double)freq[i] / dlen;
        entropy -= p * log2(p);
    }

    return (entropy < 0.0) ? 0.0 : entropy;
}

/* Check whether a file has high entropy */
int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL || isnan(threshold))
        return -1;

    if (threshold <= 0.0)
        return 1;

    if (threshold > 8.0)
        return 0;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_FILE_SIZE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_FILE_SIZE) {
        ssize_t n = read(fd, buf + total, MAX_FILE_SIZE - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;

            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buf);
        return 0;
    }

    double entropy = shannon_entropy(buf, total);
    free(buf);

    return (entropy >= threshold) ? 1 : 0;
}

/* Scan regular files directly inside a directory */
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0 || isnan(threshold))
        return 0;

    struct stat dir_stat;
    if (lstat(dir, &dir_stat) != 0 || !S_ISDIR(dir_stat.st_mode))
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int need_slash = (dir_len == 0 || dir[dir_len - 1] != '/');

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL && count < max) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(entry->d_name);
        char *full_path = malloc(dir_len + (size_t)need_slash + name_len + 1);
        if (full_path == NULL)
            break;

        memcpy(full_path, dir, dir_len);
        size_t pos = dir_len;

        if (need_slash)
            full_path[pos++] = '/';

        memcpy(full_path + pos, entry->d_name, name_len + 1);

        struct stat st;
        if (lstat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(full_path);
            continue;
        }

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(d);
    return count;
}
