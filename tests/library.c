extern int detour_fixture_data;

int fixture_data_v1 = 5;
int fixture_data_v2 = 7;

__asm__(".symver fixture_data_v1,detour_fixture_data@FIXTURE_1");
__asm__(".symver fixture_data_v2,detour_fixture_data@@FIXTURE_2");

int fixture_v1(int value) {
    return value + 2;
}

int fixture_v2(int value) {
    return 2 * value + detour_fixture_data;
}

__asm__(".symver fixture_v1,detour_fixture_call@FIXTURE_1");
__asm__(".symver fixture_v2,detour_fixture_call@@FIXTURE_2");
