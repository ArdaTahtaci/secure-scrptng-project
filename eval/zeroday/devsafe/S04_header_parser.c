#include <stdint.h>
#include <string.h>

#define NAME_MAX_LEN 32

struct msg_header {
    uint8_t version;
    char name[NAME_MAX_LEN];
};

int read_header(const uint8_t *data, size_t data_len, struct msg_header *hdr)
{
    if (data == NULL || hdr == NULL || data_len < 2)
        return -1;

    hdr->version = data[0];
    uint8_t name_len = data[1];

    if (name_len >= NAME_MAX_LEN)
        return -1;
    if (data_len - 2 < name_len)
        return -1;

    memcpy(hdr->name, data + 2, name_len);
    hdr->name[name_len] = '\0';
    return 0;
}
