#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct record {
    uint32_t id;
    uint32_t flags;
    char name[24];
};

struct record *load_batch(const uint8_t *msg, size_t msg_len, uint32_t *count_out)
{
    if (msg_len < 4)
        return NULL;

    uint32_t count = (uint32_t)msg[0] << 24 | (uint32_t)msg[1] << 16 |
                     (uint32_t)msg[2] << 8 | (uint32_t)msg[3];

    uint32_t total = count * (uint32_t)sizeof(struct record);
    struct record *recs = malloc(total);
    if (recs == NULL)
        return NULL;

    const uint8_t *p = msg + 4;
    for (uint32_t i = 0; i < count; i++) {
        if ((size_t)(p - msg) + sizeof(struct record) > msg_len)
            break;
        memcpy(&recs[i], p, sizeof(struct record));
        p += sizeof(struct record);
    }

    *count_out = count;
    return recs;
}
