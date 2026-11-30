#include <cstdio>

struct repository;
extern "C" int detour_original(int, const char **, const char *, repository *);

extern "C" int my_hook(int argc, const char **argv, const char *prefix, repository *repo) {
    std::fprintf(stderr, "[hook] argv:");
    for (int i = 0; i < argc; ++i)
        std::fprintf(stderr, " %s", argv[i]);
    std::fprintf(stderr, "\n[hook] prefix = %s\n", prefix ? prefix : "(null)");
    return detour_original(argc, argv, prefix, repo);
}
