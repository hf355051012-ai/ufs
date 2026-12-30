#include "kcmem.h"
#include "osal.h"

void *cmem_take(cmem_t *m, size_t bytes, const char *name)
{
    const size_t at = m->used;
    bytes = (bytes + 63u) & ~(size_t)63u;
    m->used += bytes;
    if (m->show) osal_log(OSAL_LOG_INFO, "  %s %llu KiB\n", name, (unsigned long long)(bytes >> 10));
    if (m->base == NULL || m->used > m->size) return NULL;
    return m->base + at;
}
