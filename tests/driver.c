#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DECLARE(name) extern int name(int);
DECLARE(target_rip)
DECLARE(target_branch)
DECLARE(target_cond)
#ifndef __aarch64__
DECLARE(target_call)
DECLARE(target_loop)
#else
DECLARE(target_adrp)
DECLARE(target_literal)
DECLARE(target_tbz)
#endif

int effects;
const int fixture_data = 19;
typedef int (*target_function)(int);

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    const struct { const char *name; target_function function; } targets[] = {
        {"target_rip", target_rip},
        {"target_branch", target_branch},
        {"target_cond", target_cond},
#ifndef __aarch64__
        {"target_call", target_call},
        {"target_loop", target_loop},
#else
        {"target_adrp", target_adrp},
        {"target_literal", target_literal},
        {"target_tbz", target_tbz},
#endif
    };
    for (unsigned i = 0; i < sizeof targets / sizeof targets[0]; ++i) {
        if (strcmp(argv[1], targets[i].name) == 0) {
            const int answer = targets[i].function(atoi(argv[2]));
            printf("%d %d %p\n", answer, effects, (void *) targets[i].function);
            return 0;
        }
    }
    return 2;
}
