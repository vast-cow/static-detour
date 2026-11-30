int detour_fixture_data = 7;

int fixture_v1(int value) {
    return value + 2;
}

int fixture_v2(int value) {
    return 2 * value + detour_fixture_data;
}

__asm__(".symver fixture_v1,detour_fixture_call@FIXTURE_1");
__asm__(".symver fixture_v2,detour_fixture_call@@FIXTURE_2");
