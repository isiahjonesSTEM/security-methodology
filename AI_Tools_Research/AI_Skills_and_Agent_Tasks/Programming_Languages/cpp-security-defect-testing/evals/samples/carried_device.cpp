/* Embedded, kernel and language boundary code. Each line marked EXPECT holds one planted defect. Wrong on purpose. */
#include "FreeRTOS.h"
#include "queue.h"
#include "stm32f4xx_hal.h"
#include <Python.h>
#include <jni.h>
#include <linux/uaccess.h>
int pulses; /* EXPECT C-CON-05 */
static QueueHandle_t events;
static int fw_version;      /* firmware update state */
void EXTI0_IRQHandler(void) {
    int one = 1;
    pulses++;
    xQueueSend(events, &one, 0); /* EXPECT C-CON-07 CPP-EXC-10 */
    printf("edge\n"); /* EXPECT CPP-EMB-04 */
    HAL_Delay(5); /* EXPECT CPP-EMB-04 */
}
int read_pulses(void) { return pulses; }
void h01(void) { *(uint32_t *)0x40020014 = 1; } /* EXPECT CPP-EMB-05 */
void h02(void) { while (!(USART1->SR & USART_SR_TXE)); } /* EXPECT CPP-EMB-06 */
void h03(void) { WDTCTL = WDTPW | WDTHOLD; } /* EXPECT CPP-EMB-08 */
void h04(FLASH_OBProgramInitTypeDef *o) {
    o->RDPLevel = OB_RDP_LEVEL_0; /* EXPECT CPP-EMB-08 */
}
int h05(uint32_t at, const uint32_t *image, unsigned n) {
    for (unsigned i = 0; i < n; i++)
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, at + 4 * i, image[i]) != HAL_OK) return -1; /* EXPECT CPP-EMB-09 */
    return 0;
}
struct req { int kind; int value; };
long plant_ioctl(struct file *f, unsigned cmd, unsigned long arg) { /* EXPECT CPP-KRN-01 */
    struct req r, out;
    switch (cmd) {
    case 1:
        copy_from_user(&r, (void __user *)arg, sizeof r); /* EXPECT C-KRN-01 */
        break;
    case 2:
        if (copy_from_user(&r, (void __user *)arg, sizeof r)) return -14; /* EXPECT CPP-KRN-03 */
        out.kind = r.kind;
        if (copy_to_user((void __user *)arg, &out, sizeof out)) return -14; /* EXPECT C-KRN-04 */
        break;
    default:
        return -25;
    }
    return 0;
}
JNIEXPORT jint JNICALL Java_plant_Gate_send(JNIEnv *env, jobject self, jstring s) {
    const char *t = (*env)->GetStringUTFChars(env, s, NULL); /* EXPECT C-FFI-02 CPP-FFI-03 */
    return t[0];
}
PyObject *set_level(PyObject *self, PyObject *args) {
    const char *b;
    int n;
    if (!PyArg_ParseTuple(args, "s#", &b, &n)) return NULL; /* EXPECT CPP-FFI-01 */
    return PyLong_FromLong(n);
}
