import SwiftUI
import UmbraCore

/// Container app.
///
/// Dark only, no accent colour from the system, no animation beyond state
/// changes. The tab bar is the whole navigation model: five surfaces, and About
/// hangs off Home's toolbar because it is read once and then rarely.
@main
struct UmbraApp: App {

    @State private var model: AppModel

    init() {
        // The real controller needs the Network Extension entitlement and a
        // Secure Enclave. The simulator has neither, so it runs against the
        // mock and no screen is dead. On a device the real controller is used
        // and a missing entitlement surfaces as a real error rather than a
        // silent mock.
        #if targetEnvironment(simulator)
        let controller: TunnelController = MockTunnelController()
        #else
        let controller: TunnelController = SystemTunnelController()
        #endif
        _model = State(initialValue: AppModel(controller: controller))
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .preferredColorScheme(.dark)
                .tint(Tokens.Signal.accent)
                .task { await model.start() }
                // Safari hands the profile to Settings and comes back here.
                .onOpenURL { model.handle($0) }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @State private var tab: Tab = .home

    enum Tab: Hashable {
        case home, apps, sweep, log, keys
    }

    var body: some View {
        TabView(selection: $tab) {
            NavigationStack {
                HomeView()
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            NavigationLink {
                                AboutView()
                            } label: {
                                Text("About")
                                    .font(Tokens.Typography.caption)
                                    .foregroundStyle(Tokens.Ink.secondary)
                            }
                            .accessibilityLabel("About Umbra and its limits")
                        }
                    }
            }
            .tabItem { Label("Home", systemImage: "shield") }
            .tag(Tab.home)

            NavigationStack { PolicyView() }
                .tabItem { Label("Apps", systemImage: "square.stack.3d.up") }
                .tag(Tab.apps)

            NavigationStack { LeakView() }
                .tabItem { Label("Sweep", systemImage: "waveform.path.ecg") }
                .tag(Tab.sweep)

            NavigationStack { LogView() }
                .tabItem { Label("Log", systemImage: "list.bullet.rectangle") }
                .tag(Tab.log)

            NavigationStack { KeysView() }
                .tabItem { Label("Keys", systemImage: "key") }
                .tag(Tab.keys)
        }
        .background(Tokens.Ground.base)
    }
}
