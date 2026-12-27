#pragma once
#include <stdbool.h>
typedef struct { bool control, metadata, upload, download; } PGChecks;
PGChecks PGRunChecks(void);
