#pragma once
#include <stdbool.h>
#include <stdint.h>
#define PG_PORT 17681
#define PG_QA_PORT 17689
enum PGHit { PGUpHit, PGDownHit, PGOtherHit, PGAccepted };
typedef void (*PGReport)(enum PGHit kind, bool sample, const char *address, uint16_t port, const char *reason);
// Start/stop on the same thread. A stop also invalidates all in-flight sessions.
int PGStartOn(uint16_t port, bool strict, bool filterBT, PGReport report);
int PGStart(bool strict, PGReport report);
void PGStop(void);
void PGTestWindow(unsigned seconds);
bool PGRunning(void);
