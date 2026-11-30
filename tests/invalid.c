#if defined(UNRESOLVED)
extern int unexpected_external(int);
int my_hook(int value) { return unexpected_external(value); }
#elif defined(ABSOLUTE)
extern int detour_original(int);
static int (*volatile original)(int) = detour_original;
int my_hook(int value) { return original(value); }
#elif defined(TLS)
static _Thread_local volatile int state;
int my_hook(int value) { return value + state; }
#elif defined(INITIALIZER)
static volatile int state;
__attribute__((constructor)) static void initialize(void) { state = 1; }
int my_hook(int value) { return value + state; }
#elif defined(OVERFLOW)
extern int detour_original(int);
__asm__(".pushsection .rodata\n.long detour_original - . + 0x80000000 + 0x100000\n.popsection");
int my_hook(int value) { return detour_original(value); }
#endif
