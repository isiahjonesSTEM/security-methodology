// Planted defects for the tests of this skill: C++ on a small device with an RTOS. Read, never built or run.
#include "stm32f4xx_hal.h"
#include "FreeRTOS.h"
#include "task.h"
#include <string>

class Uart { public: Uart() { HAL_UART_Init(&port_); } private: UART_HandleTypeDef port_{}; };
Uart console; // EXPECT CPP-EMB-02
void control_step(int v) { std::string line = std::to_string(v); show(line); } // EXPECT CPP-EMB-01
struct Filter { explicit Filter(int n) : n_(n) {} int n_ = 0; };
extern "C" void TIM2_IRQHandler() { static Filter filter(3); use(filter); } // EXPECT CPP-EMB-03
extern "C" void EXTI0_IRQHandler() { std::lock_guard<std::mutex> hold(gate); ++count; } // EXPECT CPP-EMB-04
void emb05() { auto& mode = *reinterpret_cast<std::uint32_t*>(0x40020000); mode |= 1; } // EXPECT CPP-EMB-05
void emb06() { while ((USART2->SR & 0x20) == 0) { } } // EXPECT CPP-EMB-06
void sample_task(void* arg) { std::uint8_t block[4096]; read_block(block); } // EXPECT CPP-EMB-07
void begin_tasks() { if (xTaskCreate(sample_task, "s", 256, nullptr, 2, nullptr) != pdPASS) fail(); }
void emb08() { HAL_FLASHEx_OBProgram(&open_bytes); __HAL_DBGMCU_FREEZE_IWDG(); }
void write_firmware_image(const std::uint8_t* image, int n) { flash_write(0x08010000, image, n); } // EXPECT CPP-EMB-09
extern "C" void __cxa_pure_virtual() { while (true) { } } // EXPECT CPP-EMB-10
struct Item { virtual ~Item() = default; virtual int kind() const; };
struct Hot : Item { int kind() const override; int t = 0; };
void update_loop(Item* i) { if (auto* h = dynamic_cast<Hot*>(i)) use(h->t); } // EXPECT CPP-EMB-11
class Mutex { public: Mutex() { handle_ = xSemaphoreCreateMutex(); } ~Mutex() { vSemaphoreDelete(handle_); } private: SemaphoreHandle_t handle_; }; // EXPECT CPP-EMB-12
