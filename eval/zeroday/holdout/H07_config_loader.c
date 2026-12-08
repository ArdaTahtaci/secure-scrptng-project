#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct app_config {
    char home_dir[128];
    char log_path[160];
    int verbose;
};

int load_config(struct app_config *cfg)
{
    const char *home = getenv("APP_HOME");
    if (home == NULL)
        home = "/opt/app";

    strcpy(cfg->home_dir, home);
    snprintf(cfg->log_path, sizeof(cfg->log_path), "%s/logs/app.log", cfg->home_dir);
    cfg->verbose = getenv("APP_VERBOSE") != NULL;
    return 0;
}
