#ifdef __cplusplus
extern "C" {
#endif
int detour_original(int);

static volatile int calls;
static volatile int adjustment = 3;
static const int bonuses[] = {100, 200};

__attribute__((noinline)) static int argument(int value) {
    return value + adjustment;
}

int my_hook(int value) {
    return detour_original(argument(value)) + bonuses[value < 0] + ++calls;
}
#ifdef __cplusplus
}
#endif
