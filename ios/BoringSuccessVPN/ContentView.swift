import SwiftUI

struct ContentView: View {
    @StateObject private var controller = VPNController()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label(controller.statusText, systemImage: "shield.fill")
                        .foregroundStyle(controller.status == .connected ? .green : .orange)
                    Text("Experimental on-device prototype. A connected VPN state does not prove that every app or protocol is protected.")
                        .font(.callout)
                    if controller.busy {
                        ProgressView()
                    }
                    if let error = controller.errorMessage {
                        Text(error)
                            .foregroundStyle(.red)
                    }
                    Picker("Mode", selection: $controller.mode) {
                        ForEach(ProtectionModeSetting.allCases) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    Toggle("Observe only (no protection)", isOn: $controller.observeOnly)
                    Text("Mode changes apply the next time the tunnel starts.")
                        .font(.caption)
                    HStack {
                        Button("Start") {
                            Task { await controller.activate() }
                        }
                        .disabled(controller.busy || controller.status == .connected)
                        Button("Stop") {
                            controller.deactivate()
                        }
                        .disabled(controller.busy || controller.status == .invalid)
                    }
                }

                Section("\(controller.mode.title) policy") {
                    LabeledContent("Non-TLS", value: "Pass")
                    LabeledContent("Measured third-party TLS", value: "Pass")
                    LabeledContent(
                        "Unknown / unsupported TLS",
                        value: controller.mode == .strict ? "Drop" : "Pass + TLS 1.2 check"
                    )
                    LabeledContent("QUIC / HTTP/3", value: controller.mode == .compatibility ? "Pass" : "Drop")
                    LabeledContent("DTLS / media", value: controller.mode == .strict ? "Drop" : "Pass (unprotected)")
                    LabeledContent("Local network bypass", value: "On (unprotected)")
                    LabeledContent("System traffic coverage", value: "Best-effort (unprotected gaps)")
                    LabeledContent("Upstream failure", value: "Drop")
                    LabeledContent("Learning expiry", value: "7 days")
                }

                Section("Important") {
                    Text("BoringSuccessVPN is a compensating control, not a patch for CVE-2026-114015. Manual passthrough and unrecognized traffic are unprotected.")
                    Text("Install an applicable fixed Apple release whenever one is available for this device.")
                }
            }
            .navigationTitle("BoringSuccessVPN")
            .task { await controller.refresh() }
        }
    }
}
