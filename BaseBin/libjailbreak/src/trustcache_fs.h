#ifndef TRUSTCACHE_FS_H
#define TRUSTCACHE_FS_H

#import <stdbool.h>
#import <stdint.h>
#import "trustcache.h"

void directory_collect_untrusted_cdhashes_by_path(const char *directoryPath, bool recursive, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut);
void directory_collect_all_cdhashes_by_path(const char *directoryPath, bool recursive, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut);
int jb_trustcache_add_file(const char *filePath);
int jb_trustcache_add_directory(const char *directoryPath, bool recursive);

#endif