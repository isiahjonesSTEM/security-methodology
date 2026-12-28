// Planted defects for the tests of this skill: COM, ATL, MFC and other Windows C++. Read, never built or run.
#include <windows.h>
#include <atlbase.h>

int win01(IUnknown* unk) { IPump* pump = nullptr; if (FAILED(unk->QueryInterface(IID_PPV_ARGS(&pump)))) return -1; return pump->speed(); } // EXPECT CPP-WIN-01
void win01b(IPump* pump) { pump->Release(); pump->stop(); } // EXPECT CPP-WIN-01
void win02(IPump* pump) { IValve* v = (IValve*)pump; v->shut(); } // EXPECT CPP-WIN-02
bool win03(IPump* pump) { HRESULT hr = pump->start(); if (hr) return true; return false; } // EXPECT CPP-WIN-03
void win04() { BSTR name = SysAllocString(L"pump"); use(name); free(name); } // EXPECT CPP-WIN-04
long win05(VARIANT v) { return v.lVal; } // EXPECT CPP-WIN-05
void win06() { IPump* pump = open_pump(); std::thread t([pump] { pump->start(); }); t.join(); } // EXPECT CPP-WIN-06
void win07() { check(CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_NONE, RPC_C_IMP_LEVEL_IDENTIFY, NULL, EOAC_NONE, NULL)); } // EXPECT CPP-WIN-07
class CViewer : public IObjectSafetyImpl<CViewer, INTERFACESAFE_FOR_UNTRUSTED_CALLER> {
public:
    STDMETHODIMP Save(BSTR path);
};
STDMETHODIMP CViewer::Save(BSTR path) { if (!DeleteFileW(path)) return E_FAIL; return S_OK; } // EXPECT CPP-WIN-08
STDMETHODIMP win09(int id) { if (id < 0) throw std::runtime_error("id"); return S_OK; } // EXPECT CPP-WIN-09
HRESULT win10(IStream* s, void** out) { return OleLoadFromStream(s, IID_IUnknown, out); } // EXPECT CPP-WIN-10
void win11(HWND h) { CString s; char* p = s.GetBuffer(64); if (!GetWindowTextA(h, p, 64)) return; use(s); } // EXPECT CPP-WIN-11
BEGIN_MESSAGE_MAP(CPanel, CWnd)
    ON_MESSAGE(WM_APP + 1, &CPanel::OnLevel) // EXPECT CPP-WIN-12
END_MESSAGE_MAP()
void CPanel::OnLevel(int level) { show(level); }
void win13(HWND h) { TCHAR name[64]; if (!GetWindowText(h, name, sizeof(name))) return; use(name); } // EXPECT CPP-WIN-13
void win14() { HMODULE m = LoadLibraryW(L"C:\\ProgramData\\Plant\\codec.dll"); keep(m); } // EXPECT CPP-WIN-14
void win15() { __try { step(); } __except (EXCEPTION_EXECUTE_HANDLER) { log("x"); } } // EXPECT CPP-WIN-15
void win16(SECURITY_DESCRIPTOR* sd) { SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE); } // EXPECT CPP-WIN-16
ref class Bridge { public: Bridge() : core_(new Core) {} ~Bridge() { delete core_; } private: Core* core_; }; // EXPECT CPP-WIN-17
void win18() { HANDLE h = CreateEventW(nullptr, TRUE, FALSE, nullptr); if (!SetEvent(h)) log("x"); } // EXPECT CPP-WIN-18
