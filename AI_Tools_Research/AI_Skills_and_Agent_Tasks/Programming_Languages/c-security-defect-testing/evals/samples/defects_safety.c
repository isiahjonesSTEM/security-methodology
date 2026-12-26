/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include "board.h"
static float last_pressure;
struct reading { float value; unsigned timestamp; int quality; };
struct reading tank;
void HardFault_Handler(void) { while (1) { } } /* EXPECT C-SAF-01 */
void regulate(void) {
    int level = read_level_sensor(3);
    set_valve(level * 2); /* EXPECT C-SAF-02 */
}
int too_hot(const char *text_value) {
    double degrees = atof(text_value); /* EXPECT C-INT-01 */
    if (degrees > 80.0) /* EXPECT C-SAF-03 */
        return 1;
    return 0;
}
void handle_frame(const uint8_t *frame, size_t len) {
    if (len < 4)
        return;
    set_pump_speed(frame[2]); /* EXPECT C-SAF-04 */
}
void store(float v, unsigned now) {
    tank.value = v;
    tank.timestamp = now; /* EXPECT C-SAF-05 */
}
void arm(int timeout_s) {
    int timeout_ms = timeout_s; /* EXPECT C-SAF-06 */
    start_timer(timeout_ms);
}
void move_a(void) {
    pthread_mutex_lock(&tank_lock);
    pthread_mutex_lock(&log_lock); /* EXPECT C-SAF-07 */
    pthread_mutex_unlock(&log_lock);
    pthread_mutex_unlock(&tank_lock);
}
void move_b(void) {
    pthread_mutex_lock(&log_lock);
    pthread_mutex_lock(&tank_lock); /* EXPECT C-SAF-07 */
    pthread_mutex_unlock(&tank_lock);
    pthread_mutex_unlock(&log_lock);
}
void make_lock(void) { bus_lock = xSemaphoreCreateBinary(); } /* EXPECT C-SAF-08 */
void use_bus(void) {
    if (xSemaphoreTake(bus_lock, 10) == pdTRUE) {
        bus_transfer();
        xSemaphoreGive(bus_lock);
    }
}
void control_task(void *arg) {
    for (;;) {
        run_pid(read_flow_sensor());
        vTaskDelay(10); /* EXPECT C-SAF-09 */
    }
}
void TIM2_IRQHandler(void) { HAL_IWDG_Refresh(&hiwdg); } /* EXPECT C-SAF-10 */
void service_mode(void) { interlock_bypass = 1; } /* EXPECT C-SAF-11 */
void log_task(void *arg) {
    while (1) {
        char *line = pvPortMalloc(64); /* EXPECT C-SAF-12 */
        if (line) {
            fill(line);
            vPortFree(line);
        }
        vTaskDelay(100);
    }
}
