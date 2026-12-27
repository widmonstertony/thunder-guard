struct TonyTotals { uint64_t rx, tx; unsigned interfaces; };
static bool counterRecord(const unsigned char *message, size_t bytes, uint8_t type, void *context) {
    if (type != RTM_IFINFO2) return true;
    if (bytes < sizeof(struct if_msghdr2)) return false;
    struct if_msghdr2 info;
    memcpy(&info,message,sizeof(info));
    char name[IF_NAMESIZE];
    struct TonyTotals *totals=context;
    if (if_indextoname(info.ifm_index,name) &&
        (!strcmp(name,"en0") || !strncmp(name,"pdp_ip",6)) &&
        !(info.ifm_flags & IFF_LOOPBACK)) {
        if (UINT64_MAX-totals->rx < info.ifm_data.ifi_ibytes ||
            UINT64_MAX-totals->tx < info.ifm_data.ifi_obytes) return false;
        totals->rx += info.ifm_data.ifi_ibytes;
        totals->tx += info.ifm_data.ifi_obytes;
        ++totals->interfaces;
    }
    return true;
}

static BOOL counters(uint64_t *received, uint64_t *sent) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
    size_t length = 0;
    *received = *sent = 0;
    if (sysctl(mib, 6, NULL, &length, NULL, 0) || !length || length > 4 * 1024 * 1024) {
        counterReadError=[NSString stringWithFormat:@"size:%d",errno];
        return NO;
    }
    length=MIN(length+16384,(size_t)4*1024*1024);
    unsigned char *buffer = malloc(length);
    if (!buffer) { counterReadError=@"allocation"; return NO; }
    BOOL success = !sysctl(mib, 6, buffer, &length, NULL, 0);
    if (!success) counterReadError=[NSString stringWithFormat:@"read:%d",errno];
    struct TonyTotals totals={0};
    if (success && !TonyVisitRouteMessages(buffer,length,counterRecord,&totals)) {
        success=NO; counterReadError=@"malformed-record";
    }
    if (success && !totals.interfaces) { success=NO; counterReadError=@"no-interface"; }
    if (success) { *received=totals.rx; *sent=totals.tx; counterReadError=@"none"; }
    free(buffer);
    return success;
}

static double monotonicTime(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &t)) return 0;
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
