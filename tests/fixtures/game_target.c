/* Test target for the memory scanner / cheat table tests: a tiny "game" with
 * a static pointer chain  g_world -> World.player -> Player.health  and a
 * function that writes health, so pointer scans and "find what writes" have
 * something real to find. Commands on stdin: hit, gold, heal, show, quit. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct { int health; int gold; float speed; double score; char name[16]; } Player;
typedef struct { int level; int pad; Player *player; } World;

World *g_world;                                   /* static base pointer (in the executable's .bss) */

__attribute__((noinline)) void take_damage(Player *p, int n) { p->health -= n; }
__attribute__((noinline)) void add_gold(Player *p, int n) { p->gold += n; }

int main(void) {
    for (int i = 0; i < 64; i++) (void)malloc(48);     /* push the player away from the heap start */
    g_world = calloc(1, sizeof(World));
    g_world->level = 3;
    g_world->player = calloc(1, sizeof(Player));
    Player *p = g_world->player;
    p->health = 100; p->gold = 31337; p->speed = 2.5f; p->score = 1234.5;
    strcpy(p->name, "DFT-hero");
    printf("%p %p %p %p\n", (void *)&g_world, (void *)g_world, (void *)p, (void *)&take_damage);
    fflush(stdout);
    char line[64];
    int quit = 0;
    while (fgets(line, sizeof line, stdin)) {
        if (!strncmp(line, "hit", 3)) take_damage(p, 7);
        else if (!strncmp(line, "gold", 4)) add_gold(p, 100);
        else if (!strncmp(line, "heal", 4)) p->health = 100;
        else if (!strncmp(line, "quit", 4)) { quit = 1; break; }
        printf("%d %d %.2f %s\n", p->health, p->gold, p->speed, p->name);
        fflush(stdout);
    }
    while (!quit) pause();       /* no input (started without a console): keep running like a real game */
    return 0;
}
