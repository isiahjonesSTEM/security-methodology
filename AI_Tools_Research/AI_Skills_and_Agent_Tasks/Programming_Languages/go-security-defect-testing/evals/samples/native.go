// Go that calls C.
package samples

/*
#include <stdlib.h>
#include <string.h>
struct table { void *rows; };
int driver_open(const char *name);
void driver_keep(void *p);
*/
import "C"

import "unsafe"

type rows struct{ names []string }

func open(name string) {
	c := C.CString(name) // EXPECT GO-CGO-01
	C.driver_open(c)     // EXPECT GO-CGO-04
}

func answer(p unsafe.Pointer, reqSize C.int) []byte {
	return C.GoBytes(p, reqSize) // EXPECT GO-CGO-02
}

func hand(r rows) {
	C.driver_keep(unsafe.Pointer(&r)) // EXPECT GO-CGO-03
}

func early(name string) int {
	c := C.CString(name)
	C.free(unsafe.Pointer(c))
	return int(C.strlen(c)) // EXPECT GO-CGO-05
}
