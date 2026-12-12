// SPDX-License-Identifier: GPL-2.0-or-later
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include "json.h"

/* Return the length of a well-formed UTF-8 sequence, or zero for an invalid
 * leading byte/sequence.  JSON strings must contain valid UTF-8. */
static size_t utf8_sequence_length(const unsigned char *s)
{
    unsigned char c = s[0];
    if (c < 0x80) return 1;
    if (c >= 0xc2 && c <= 0xdf && (s[1] & 0xc0) == 0x80) return 2;
    if (c >= 0xe0 && c <= 0xef && s[1] && s[2]) {
        if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80) return 0;
        if ((c == 0xe0 && s[1] < 0xa0) || (c == 0xed && s[1] >= 0xa0)) return 0;
        return 3;
    }
    if (c >= 0xf0 && c <= 0xf4 && s[1] && s[2] && s[3]) {
        if ((s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80 || (s[3] & 0xc0) != 0x80) return 0;
        if ((c == 0xf0 && s[1] < 0x90) || (c == 0xf4 && s[1] >= 0x90)) return 0;
        return 4;
    }
    return 0;
}

void json_escape(const char *src, char *dst, size_t dst_size)
{
    size_t j = 0;

    if (!src || !dst || dst_size == 0)
        return;

    dst[0] = '\0';
    for (size_t i = 0; src[i];) {
        unsigned char c = src[i];
        char escaped[7];
        size_t n = 0, consumed = 1;
        bool copy_source = false;
        switch (c) {
        case '"': escaped[0] = '\\'; escaped[1] = '"'; n = 2; break;
        case '\\': escaped[0] = '\\'; escaped[1] = '\\'; n = 2; break;
        case '\b': escaped[0] = '\\'; escaped[1] = 'b'; n = 2; break;
        case '\f': escaped[0] = '\\'; escaped[1] = 'f'; n = 2; break;
        case '\n': escaped[0] = '\\'; escaped[1] = 'n'; n = 2; break;
        case '\r': escaped[0] = '\\'; escaped[1] = 'r'; n = 2; break;
        case '\t': escaped[0] = '\\'; escaped[1] = 't'; n = 2; break;
        default:
            if (c < 0x20) {
                snprintf(escaped, sizeof(escaped), "\\u%04x", c);
                n = 6;
            } else {
                size_t sequence_length = utf8_sequence_length((const unsigned char *)src + i);
                if (!sequence_length) {
                    memcpy(escaped, "\\ufffd", 6);
                    n = 6;
                } else {
                    consumed = sequence_length;
                    n = sequence_length;
                    copy_source = true;
                }
            }
            break;
        }
        if (n >= dst_size - j) break;
        if (copy_source)
            memcpy(dst + j, src + i, n);
        else
            memcpy(dst + j, escaped, n);
        j += n;
        i += consumed;
    }
    dst[j] = '\0';
}
