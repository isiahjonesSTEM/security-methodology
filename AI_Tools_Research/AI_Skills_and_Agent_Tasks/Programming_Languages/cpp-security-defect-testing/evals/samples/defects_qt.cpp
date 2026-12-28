// Planted defects for the tests of this skill: Qt, libraries, borders to other languages, models. Read, never built or run.
#include <QApplication>
#include <QWebChannel>
#include <Eigen/Dense>
#include <opencv2/core.hpp>
#include <onnxruntime_cxx_api.h>

void Panel::onClosed() { delete dialog_; } // EXPECT CPP-QTF-01
void Panel::hook() { connect(timer_, &QTimer::timeout, [this] { refresh(); }); } // EXPECT CPP-QTF-01
class Panel : public QWidget {
    Q_OBJECT
public:
    Panel() { label_ = std::make_unique<QLabel>(this); } // EXPECT CPP-QTF-02
    void work() { std::thread t([this] { status_->setText("x"); }); t.join(); } // EXPECT CPP-QTF-03
    void page() { view_.setSource(QUrl("http://plant.lan/panel.qml")); } // EXPECT CPP-QTF-04 CPP-NET-01
    void note(QTcpSocket* s) { QByteArray raw = s->readAll(); text_->setHtml(raw); } // EXPECT CPP-QTF-05
private:
    std::unique_ptr<QLabel> label_; QLabel* status_ = nullptr; QQuickView view_; QTextBrowser* text_ = nullptr; QDialog* dialog_ = nullptr;
};
class Bridge : public QObject { // EXPECT CPP-QTF-06
    Q_OBJECT
public:
    Q_INVOKABLE void writeFile(const QString& name, const QString& body);
};
void show(QWebChannel& channel, Bridge* b) { channel.registerObject("bridge", b); }
void who() { auto* b = qobject_cast<QPushButton*>(sender()); b->setText("on"); } // EXPECT CPP-QTF-07

// ---------- libraries
double lib01(const std::string& path) { cv::Mat m = cv::imread(path); return m.at<double>(0, 0); } // EXPECT CPP-LIB-01
double lib02(const Eigen::MatrixXd& a, const Eigen::MatrixXd& b) { auto c = a * b; return c(0, 0); } // EXPECT CPP-LIB-02
#include <glog/logging.h>
void lib03(int n) { CHECK(n > 0); } // EXPECT CPP-LIB-03

// ---------- other languages
struct Pump { int speed = 0; };
extern "C" {
int pump_speed(Pump* p) { return p->speed; } // EXPECT CPP-FFI-01
void pump_scale(int k) { if (k < 0) throw std::runtime_error("k"); scale(k); } // EXPECT CPP-FFI-02
std::string pump_name(int id) { return name_of(id); } // EXPECT CPP-FFI-05
}
py::object ffi03(PyObject* row) { return py::reinterpret_borrow<py::object>(PyLong_FromLong(4)); } // EXPECT CPP-FFI-03
class Wave { public: void take(py::array_t<double> samples) { at_ = samples.data(); } private: const double* at_ = nullptr; }; // EXPECT CPP-FFI-04

// ---------- models
float* air01(Ort::Value& input_tensor) { return input_tensor.GetTensorMutableData<float>(); } // EXPECT CPP-AIR-01
__global__ void air02(float* out, const float* in, int n) { out[threadIdx.x] = in[threadIdx.x]; } // EXPECT CPP-AIR-02
void air03(float* host, const float* dev, int n, cudaStream_t s) { check(cudaMemcpyAsync(host, dev, n * 4, cudaMemcpyDeviceToHost, s)); use(host[0]); } // EXPECT CPP-AIR-03
void air04(Net& net, const Frame& f) { float opening = net.predict(f); set_valve(opening); } // EXPECT CPP-AIR-04
void air05(OrtSessionOptions* o, const char* plugin_path, void** h) { check(OrtGetApi()->RegisterCustomOpsLibrary(o, plugin_path, h)); } // EXPECT CPP-AIR-05
