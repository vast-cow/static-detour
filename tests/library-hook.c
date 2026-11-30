extern int detour_original(int);
extern int detour_fixture_call(int);
extern int fixture_old_call(int);
__asm__(".symver fixture_old_call,detour_fixture_call@FIXTURE_1");

extern int detour_fixture_data;
static int *volatile fixture_pointer = &detour_fixture_data;

int my_hook(int value) {
    ++*fixture_pointer;
    return detour_original(value) + detour_fixture_call(value) + fixture_old_call(value) +
           detour_fixture_data;
}
