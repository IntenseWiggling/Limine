#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <lib/bootcount.h>
#include <lib/libc.h>
#if defined(UEFI)
#  include <efi.h>
#  include <lib/bli.h>
#  include <lib/misc.h>
#  include <lib/part.h>
#  include <lib/print.h>
#  include <lib/uri.h>
#  include <lib/utf.h>
#  include <mm/pmm.h>
#endif

// Keeps both counters within an unsigned int.
#define DIGITS_MAX ((size_t)9)

// The counters go before the extension, which starts at the last dot.
static size_t stem_length(const char *plain) {
    size_t len = strlen(plain);
    for (size_t i = len; i-- > 0; ) {
        if (plain[i] == '.') {
            return i;
        }
    }
    return len;
}

static size_t parse_number(const char *s, unsigned int *value) {
    size_t width = 0;
    *value = 0;
    while (s[width] >= '0' && s[width] <= '9') {
        if (width == DIGITS_MAX) {
            return 0;
        }
        *value = *value * 10 + (unsigned int)(s[width] - '0');
        width++;
    }
    return width;
}

static char *put_number(char *p, unsigned int value, size_t width) {
    for (size_t i = width; i-- > 0; ) {
        p[i] = (char)('0' + value % 10);
        value /= 10;
    }
    return p + width;
}

bool bootcount_name_parse(const char *name, const char *plain, struct bootcount *count) {
    size_t stem = stem_length(plain);
    if (strncmp(name, plain, stem) != 0 || name[stem] != '+') {
        return false;
    }

    const char *p = name + stem + 1;
    count->left_width = parse_number(p, &count->left);
    if (count->left_width == 0) {
        return false;
    }
    p += count->left_width;

    count->done = 0;
    count->done_width = 0;
    if (*p == '-') {
        p++;
        count->done_width = parse_number(p, &count->done);
        if (count->done_width == 0) {
            return false;
        }
        p += count->done_width;
    }

    return strcmp(p, plain + stem) == 0;
}

// Each counter keeps its width, tries done stopping at the most that fits it.
bool bootcount_name_next(char *buf, size_t buf_size, const char *plain,
                         const struct bootcount *count) {
    size_t stem = stem_length(plain);
    size_t done_width = count->done_width == 0 ? 1 : count->done_width;
    size_t len = strlen(plain) + 1 + count->left_width + 1 + done_width;
    if (len >= buf_size) {
        return false;
    }

    unsigned int done_max = 9;
    for (size_t i = 1; i < done_width; i++) {
        done_max = done_max * 10 + 9;
    }

    char *p = buf;
    memcpy(p, plain, stem);
    p += stem;
    *p++ = '+';
    p = put_number(p, count->left == 0 ? 0 : count->left - 1, count->left_width);
    *p++ = '-';
    p = put_number(p, count->done >= done_max ? done_max : count->done + 1, done_width);
    strcpy(p, plain + stem);
    return true;
}

#if defined(UEFI)

// A FAT long name is at most 255 UTF-16 code units, each at most 3 bytes of
// UTF-8.
#define NAME_UNITS ((size_t)256)
#define NAME_BYTES ((size_t)(255 * 3 + 1))

#define INFO_SIZE (EFI_SIZE_OF_EFI_FILE_INFO + NAME_UNITS * sizeof(uint16_t))

// uint64_t for the alignment of struct efi_file_info.
struct info_buf {
    uint64_t words[(INFO_SIZE + 7) / 8];
};

struct counted {
    struct efi_file_protocol *dir;
    // As the directory spells it.
    char name[NAME_BYTES];
    struct bootcount count;
};

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash == NULL ? path : slash + 1;
}

// Rooted and backslash-separated, with no empty components, as both the
// file protocol and systemd-bless-boot want a path.
static uint16_t *efi_path(const char *path, size_t len) {
    uint16_t *out = ext_mem_alloc((len + 2) * sizeof(uint16_t));
    size_t units;
    utf8_to_utf16(out + 1, len + 1, path, len, &units);

    size_t j = 0;
    out[j++] = '\\';
    for (size_t i = 1; i <= units; i++) {
        if (out[i] == '/') {
            if (out[j - 1] != '\\') {
                out[j++] = '\\';
            }
            continue;
        }
        out[j++] = out[i];
    }
    if (j > 1 && out[j - 1] == '\\') {
        j--;
    }
    out[j] = 0;
    return out;
}

static struct efi_file_protocol *open_dir(struct volume *vol, const char *path, size_t len) {
    if (vol->efi_part_handle == NULL) {
        return NULL;
    }

    struct efi_guid sfs_guid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    struct efi_simple_file_system_protocol *sfs = NULL;
    efi_status status = gBS->handle_protocol(vol->efi_part_handle, &sfs_guid, (void **)&sfs);
    if (status != EFI_SUCCESS || sfs == NULL) {
        return NULL;
    }

    struct efi_file_protocol *root = NULL;
    status = sfs->open_volume(sfs, &root);
    if (status != EFI_SUCCESS || root == NULL) {
        return NULL;
    }

    uint16_t *dir_path = efi_path(path, len);
    struct efi_file_protocol *dir = NULL;
    status = root->open(root, &dir, dir_path, EFI_FILE_MODE_READ, 0);
    pmm_free(dir_path, (len + 2) * sizeof(uint16_t));
    root->close(root);

    return status == EFI_SUCCESS ? dir : NULL;
}

// Whether path names no file, but a file with counters in its place. The
// caller closes found->dir.
static bool find_counted(struct volume *vol, const char *path, struct counted *found) {
    const char *plain = base_name(path);
    uint16_t plain_wide[NAME_UNITS];
    if (*plain == '\0'
     || !utf8_to_utf16(plain_wide, NAME_UNITS, plain, strlen(plain), NULL)) {
        return false;
    }

    struct efi_file_protocol *dir = open_dir(vol, path, (size_t)(plain - path));
    if (dir == NULL) {
        return false;
    }

    struct efi_file_protocol *file = NULL;
    if (dir->open(dir, &file, plain_wide, EFI_FILE_MODE_READ, 0) == EFI_SUCCESS) {
        file->close(file);
        dir->close(dir);
        return false;
    }

    for (;;) {
        struct info_buf buf;
        struct efi_file_info *info = (struct efi_file_info *)&buf;
        size_t size = sizeof(struct info_buf);
        if (dir->read(dir, &size, info) != EFI_SUCCESS || size == 0) {
            break;
        }
        if ((info->attribute & EFI_FILE_DIRECTORY) != 0) {
            continue;
        }

        size_t units = (size - EFI_SIZE_OF_EFI_FILE_INFO) / sizeof(uint16_t);
        if (utf16_to_utf8(found->name, NAME_BYTES, info->file_name, units, NULL)
         && bootcount_name_parse(found->name, plain, &found->count)) {
            found->dir = dir;
            return true;
        }
    }

    dir->close(dir);
    return false;
}

static bool rename_file(struct efi_file_protocol *dir, const char *from, const char *to) {
    if (strcmp(from, to) == 0) {
        return true;
    }

    uint16_t wide[NAME_UNITS];
    if (!utf8_to_utf16(wide, NAME_UNITS, from, strlen(from), NULL)) {
        return false;
    }

    struct efi_file_protocol *file = NULL;
    efi_status status = dir->open(dir, &file, wide, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (status != EFI_SUCCESS) {
        printv("bootcount: Failed to open `%s` for writing (%X)\n", from, (uint64_t)status);
        return false;
    }

    struct efi_guid info_guid = EFI_FILE_INFO_ID;
    struct info_buf buf;
    struct efi_file_info *info = (struct efi_file_info *)&buf;
    size_t size = sizeof(struct info_buf);
    status = file->get_info(file, &info_guid, &size, info);

    size_t units;
    if (status == EFI_SUCCESS
     && !utf8_to_utf16(info->file_name, NAME_UNITS, to, strlen(to), &units)) {
        status = EFI_BAD_BUFFER_SIZE;
    }

    // Changing the name in a file's information renames it (UEFI 2.11
    // section 13.5).
    if (status == EFI_SUCCESS) {
        info->size = EFI_SIZE_OF_EFI_FILE_INFO + (units + 1) * sizeof(uint16_t);
        status = file->set_info(file, &info_guid, info->size, info);
    }
    if (status == EFI_SUCCESS) {
        status = file->flush(file);
    }
    file->close(file);

    if (status != EFI_SUCCESS) {
        printv("bootcount: Failed to rename `%s` to `%s` (%X)\n", from, to, (uint64_t)status);
        return false;
    }
    return true;
}

// The offset in uri of what uri_resolve() gives as its path.
static size_t path_offset(const char *uri) {
    const char *p = strchr(uri, '(');
    while (strncmp(p, "):/", 3) != 0) {
        p++;
    }
    return (size_t)(p + 3 - uri);
}

char *bootcount_use(char *uri) {
    char *path;
    struct volume *vol = uri_volume(uri, &path);
    if (vol == NULL) {
        return uri;
    }

    struct counted found;
    if (!find_counted(vol, path, &found)) {
        return uri;
    }

    const char *plain = base_name(path);
    size_t dir_len = (size_t)(plain - path);
    size_t plain_len = strlen(plain);

    // A file whose attempt cannot be recorded is booted all the same, and
    // without the variable nothing takes the boot for a counted one.
    char next[NAME_BYTES];
    bool renamed = bootcount_name_next(next, NAME_BYTES, plain, &found.count)
                && rename_file(found.dir, found.name, next);
    found.dir->close(found.dir);
    const char *name = renamed ? next : found.name;
    size_t name_len = strlen(name);

    if (renamed) {
        // The firmware wrote the directory behind the back of our driver.
        volume_forget_cache(vol);

        size_t counted_len = dir_len + name_len;
        char *counted_path = ext_mem_alloc(counted_len + 1);
        memcpy(counted_path, path, dir_len);
        strcpy(counted_path + dir_len, name);
        uint16_t *wide = efi_path(counted_path, counted_len);
        bli_set_boot_count_path(wide);
        pmm_free(wide, (counted_len + 2) * sizeof(uint16_t));
        pmm_free(counted_path, counted_len + 1);

        printv("bootcount: `%s` has %u of %u tries left\n", name,
               found.count.left == 0 ? 0 : found.count.left - 1,
               found.count.left + found.count.done);
    }

    size_t plain_offset = path_offset(uri) + dir_len;
    size_t uri_len = strlen(uri);
    char *counted_uri = ext_mem_alloc(uri_len - plain_len + name_len + 1);
    memcpy(counted_uri, uri, plain_offset);
    memcpy(counted_uri + plain_offset, name, name_len);
    strcpy(counted_uri + plain_offset + name_len, uri + plain_offset + plain_len);
    return counted_uri;
}

bool bootcount_is_bad(char *uri) {
    char *path;
    struct volume *vol = uri_volume(uri, &path);
    if (vol == NULL) {
        return false;
    }

    struct counted found;
    if (!find_counted(vol, path, &found)) {
        return false;
    }
    found.dir->close(found.dir);

    return found.count.left == 0;
}

#endif // defined(UEFI)
