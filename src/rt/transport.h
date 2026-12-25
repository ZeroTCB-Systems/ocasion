/* transport.h - POSIX shm channels for the Linux PD runtime */
#ifndef OC_TRANSPORT_H
#define OC_TRANSPORT_H

#include "ocasion.h"

/* create (monitor) or attach (PD) a channel named /oc_<run>_<name> */
int  oc_shm_create(const char *run, const char *name, oc_channel **out);
int  oc_shm_attach(const char *run, const char *name, oc_channel **out);
void oc_shm_close(const char *run, const char *name, int destroy);

#endif /* OC_TRANSPORT_H */
