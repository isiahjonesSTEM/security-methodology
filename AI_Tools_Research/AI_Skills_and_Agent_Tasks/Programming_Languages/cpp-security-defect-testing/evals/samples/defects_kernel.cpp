// Planted defects for the tests of this skill: drivers in C++. Read, never built or run.
#include <ntddk.h>
#include <wdf.h>
#define IOCTL_PLANT_WRITE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS) // EXPECT CPP-KRN-01
struct Request { ULONG size; ULONG id; };
struct Trace { ~Trace(); int id = 0; };
NTSTATUS krn02(int id) { if (id < 0) throw 1; return STATUS_SUCCESS; } // EXPECT CPP-KRN-02
NTSTATUS krn03(PIO_STACK_LOCATION s) { auto* q = static_cast<Request*>(s->Parameters.DeviceIoControl.Type3InputBuffer); if (q->size > 64) return STATUS_INVALID_PARAMETER; RtlCopyMemory(room, q, q->size); return STATUS_SUCCESS; } // EXPECT CPP-KRN-03
void krn04(PKSPIN_LOCK lock) { KIRQL old; KeAcquireSpinLock(lock, &old); { Trace t; mark(t); } KeReleaseSpinLock(lock, old); } // EXPECT CPP-KRN-04
