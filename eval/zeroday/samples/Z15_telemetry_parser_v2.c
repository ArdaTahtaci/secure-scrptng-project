#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define MAX_LABEL 64

struct sensor_frame {
    uint16_t sensor_id;
    char label[MAX_LABEL];
    float value;
};

int parse_frame(const uint8_t *buf, size_t buf_len, struct sensor_frame *out)
{
    if (buf == NULL || out == NULL || buf_len < 4)
        return -1;

    out->sensor_id = (uint16_t)(buf[0] << 8 | buf[1]);
    size_t label_len = (size_t)buf[2] << 8 | buf[3];

    if (label_len > MAX_LABEL - 1)
        return -1;
    if (buf_len - 4 < label_len + sizeof(float))
        return -1;

    memcpy(out->label, buf + 4, label_len);
    out->label[label_len] = '\0';

    memcpy(&out->value, buf + 4 + label_len, sizeof(float));
    return 0;
}
