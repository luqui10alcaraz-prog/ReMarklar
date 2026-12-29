/* Minimal Darwin 1 userspace probe. No SDK, libc, dyld or Apple disc. */
static int sc(int number, int a, int b, int c, int d, int e) {
    int result;
    __asm__ volatile("pushl %6; pushl %5; pushl %4; pushl %3; pushl %2; pushl $0;"
                     "lcall $0x2b,$0; jnc 1f; negl %%eax; 1: addl $24,%%esp"
                     : "=a"(result) : "0"(number), "r"(a), "r"(b), "r"(c),
                       "r"(d), "r"(e) : "memory", "cc");
    return result;
}

#define SAY(s) sc(4, fd, (int)(s), sizeof(s)-1, 0, 0)

/* For the disposable C600 fixture only. Verify a full PRD boundary and
 * a partial final sector, then remount read-only before leaving QEMU. */
static unsigned char data[65536+513];
static int args[128];
static int storage(int fd) {
    const int name = (int)"/probe.bin";
    int f = sc(5, name, 0, 0, 0, 0);
    if (f >= 0) {
        if (sc(3, f, (int)data, sizeof(data), 0, 0) != sizeof(data)) return 1;
        for (unsigned i = 0; i < sizeof(data); i++)
            if (data[i] != (unsigned char)(i*17 + (i >> 8))) return 2;
        sc(6, f, 0, 0, 0, 0);
        SAY("C600: persistent read PASS\n");
        return 0;
    }
    if (f != -2) return 3; /* ENOENT */
    if (sc(167, (int)"hfs", (int)"/", 0x10000, (int)args, 0)) return 4;
    f = sc(5, name, 0x0a02, 0600, 0, 0); /* O_EXCL | O_CREAT | O_RDWR */
    if (f < 0) return 5;
    for (unsigned i = 0; i < sizeof(data); i++)
        data[i] = (unsigned char)(i*17 + (i >> 8));
    if (sc(4, f, (int)data, sizeof(data), 0, 0) != sizeof(data)) return 6;
    if (sc(95, f, 0, 0, 0, 0) || sc(6, f, 0, 0, 0, 0)) return 7;
    sc(36, 0, 0, 0, 0, 0);
    if (sc(167, (int)"hfs", (int)"/", 0x10001, (int)args, 0)) return 8;
    SAY("C600: fsync and read-only remount PASS\n");
    return 0;
}

void start(void) __asm__("start");
void start(void) {
    int fd = sc(5, (int)"/dev/console", 2, 0, 0, 0);
    SAY("C600: HFS+ mach_init running\n");
    unsigned a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    if ((d & 0x07800000) == 0x03800000 && !(c & 1)) {
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000000u));
        if (a >= 0x80000001u)
            __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000001u));
        else d = 0;
        if (!(d & (1u<<29))) SAY("C600: MMX FXSR SSE, no SSE2/SSE3/LM\n");
    }
    int error = storage(fd);
    if (error) {
        char digit[] = {'0'+error,'\n'};
        SAY("C600: storage FAIL step ");
        sc(4, fd, (int)digit, 2, 0, 0);
    }
    for (;;) {
        int tv[2] = {1,0};
        if (!sc(93, 0, 0, 0, 0, (int)tv)) SAY("C600: timer wakeup\n");
    }
}
