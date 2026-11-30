#include <cstdio>

extern "C" int detour_original(int argc, const char **argv, const char *prefix, struct repository *repo);

extern "C" int my_hook(int argc, const char **argv, const char *prefix, struct repository *repo) {
  fprintf(stderr, "[hook] argv: %s", argv[0]);
  for(int i = 1; i < argc; i++) {
    fprintf(stderr, " %s", argv[i]);
  }
  fprintf(stderr, "\n");
  fprintf(stderr, "[hook] prefix = %s\n", prefix);

  return detour_original(argc, argv, prefix, repo);
}
