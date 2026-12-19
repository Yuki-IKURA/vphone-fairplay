import AppKit
import SwiftUI
import UniformTypeIdentifiers
import VFPKit

extension Color {
    static let vfpBgTop = Color(red: 0.035, green: 0.048, blue: 0.095)
    static let vfpBgBottom = Color(red: 0.055, green: 0.070, blue: 0.135)
    static let vfpCard = Color.white.opacity(0.055)
    static let vfpStroke = Color.white.opacity(0.09)
    static let vfpAccent = Color(red: 0.32, green: 0.85, blue: 0.98)
    static let vfpMint = Color(red: 0.37, green: 0.94, blue: 0.72)
    static let vfpAmber = Color(red: 1.0, green: 0.77, blue: 0.40)
    static let vfpCoral = Color(red: 1.0, green: 0.43, blue: 0.49)
    static let vfpViolet = Color(red: 0.58, green: 0.52, blue: 1.0)
}

struct Panel<Content: View>: View {
    let title: String
    let icon: String
    let content: () -> Content

    init(_ title: String, icon: String, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.icon = icon
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.vfpAccent)
                Text(title)
                    .font(.system(size: 13, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white.opacity(0.92))
                Spacer()
            }
            content()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color.vfpCard)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.vfpStroke, lineWidth: 1)
        )
    }
}

struct StatusRow: View {
    enum State {
        case ok
        case warn
        case bad
        case idle

        var color: Color {
            switch self {
            case .ok: return .vfpMint
            case .warn: return .vfpAmber
            case .bad: return .vfpCoral
            case .idle: return .white.opacity(0.35)
            }
        }
    }

    let label: String
    let value: String
    let state: State

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(state.color)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(.white.opacity(0.58))
            Spacer(minLength: 8)
            Text(value)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(state.color.opacity(0.95))
                .lineLimit(1)
        }
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    var tint: Color = .vfpAccent

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold, design: .rounded))
            .foregroundStyle(Color(red: 0.02, green: 0.07, blue: 0.11))
            .padding(.horizontal, 16)
            .frame(height: 42)
            .frame(maxWidth: .infinity)
            .background(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [tint, tint.opacity(0.78)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            )
            .shadow(color: tint.opacity(0.25), radius: 12, x: 0, y: 5)
            .opacity(configuration.isPressed ? 0.82 : 1)
            .scaleEffect(configuration.isPressed ? 0.985 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct SecondaryButtonStyle: ButtonStyle {
    var compact = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: compact ? 12 : 12.5, weight: .medium, design: .rounded))
            .foregroundStyle(.white.opacity(0.88))
            .padding(.horizontal, compact ? 10 : 12)
            .frame(height: compact ? 32 : 36)
            .frame(maxWidth: compact ? nil : .infinity)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.white.opacity(configuration.isPressed ? 0.13 : 0.07))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
            .scaleEffect(configuration.isPressed ? 0.985 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct BannerView: View {
    let banner: BannerMessage

    private var tint: Color {
        switch banner.kind {
        case .success: return .vfpMint
        case .error: return .vfpCoral
        case .info: return .vfpAccent
        }
    }

    private var icon: String {
        switch banner.kind {
        case .success: return "checkmark.circle.fill"
        case .error: return "exclamationmark.triangle.fill"
        case .info: return "info.circle.fill"
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(tint)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 3) {
                Text(banner.title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.94))
                if let detail = banner.detail, !detail.isEmpty {
                    Text(detail)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.white.opacity(0.66))
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(11)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(tint.opacity(0.10))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(tint.opacity(0.25), lineWidth: 1)
        )
    }
}

struct ContentView: View {
    private enum ImportKind {
        case ipa
        case snapshot
    }

    private enum WorkTab: String {
        case decrypt
        case download
    }

    @EnvironmentObject private var model: AppModel
    @AppStorage("vfp.selectedTab") private var selectedTabRaw = WorkTab.decrypt.rawValue
    @State private var importKind: ImportKind?
    @State private var pendingImportKind: ImportKind?
    @State private var isDropTarget = false

    var body: some View {
        ZStack {
            background

            VStack(spacing: 0) {
                header
                    .padding(.horizontal, 24)
                    .padding(.top, 22)
                    .padding(.bottom, 10)

                tabBar
                    .padding(.horizontal, 24)
                    .padding(.bottom, 14)

                switch selectedTab {
                case .decrypt:
                    ScrollView {
                        HStack(alignment: .top, spacing: 18) {
                            leftColumn
                                .frame(width: 326)
                            rightColumn
                                .frame(maxWidth: .infinity)
                        }
                        .padding(.horizontal, 24)
                        .padding(.bottom, 18)
                    }
                case .download:
                    ScrollView {
                        downloadPage
                            .padding(.horizontal, 24)
                            .padding(.bottom, 18)
                    }
                }

                footer
                    .padding(.horizontal, 24)
                    .padding(.vertical, 10)
            }
        }
        .frame(minWidth: 1000, minHeight: 720)
        .preferredColorScheme(.dark)
        .fileImporter(
            isPresented: importPresented,
            allowedContentTypes: importContentTypes,
            allowsMultipleSelection: false
        ) { result in
            let kind = pendingImportKind ?? importKind
            pendingImportKind = nil
            importKind = nil
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                switch kind {
                case .ipa:
                    model.setIPA(url)
                case .snapshot:
                    model.setSnapshot(url)
                case .none:
                    break
                }
            case .failure(let error):
                model.fail(error.localizedDescription)
            }
        }
    }

    private var importPresented: Binding<Bool> {
        Binding(
            get: { importKind != nil },
            set: { presented in
                if !presented { importKind = nil }
            }
        )
    }

    private var importContentTypes: [UTType] {
        switch importKind {
        case .ipa:
            return [UTType(filenameExtension: "ipa") ?? .data]
        case .snapshot:
            return [UTType(filenameExtension: "snapshot") ?? .data]
        case .none:
            return [.data]
        }
    }

    private func beginImport(_ kind: ImportKind) {
        pendingImportKind = kind
        importKind = kind
    }

    private var background: some View {
        ZStack {
            LinearGradient(
                colors: [.vfpBgTop, .vfpBgBottom],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            Circle()
                .fill(Color.vfpAccent.opacity(0.14))
                .frame(width: 420, height: 420)
                .blur(radius: 130)
                .offset(x: 330, y: -280)
            Circle()
                .fill(Color.vfpViolet.opacity(0.12))
                .frame(width: 420, height: 420)
                .blur(radius: 140)
                .offset(x: -360, y: 300)
        }
        .ignoresSafeArea()
    }

    private var header: some View {
        HStack(spacing: 14) {
            if let icon = brandIcon {
                Image(nsImage: icon)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 48, height: 48)
                    .shadow(color: Color.black.opacity(0.32), radius: 10, x: 0, y: 5)
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color.vfpAccent, Color.vfpViolet],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 46, height: 46)
                        .shadow(color: Color.vfpAccent.opacity(0.28), radius: 14, x: 0, y: 6)
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 21, weight: .semibold))
                        .foregroundStyle(Color(red: 0.03, green: 0.07, blue: 0.12))
                }
            }

            VStack(alignment: .leading, spacing: 3) {
                Text("VPhone FairPlay")
                    .font(.system(size: 23, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                Text("Mac 本地授权模型 · 个性化 IPA 离线解密")
                    .font(.system(size: 12))
                    .foregroundStyle(.white.opacity(0.52))
            }

            Spacer()

            HStack(spacing: 10) {
                HStack(spacing: 7) {
                    if model.isBusy {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(.white.opacity(0.8))
                    } else {
                        Circle()
                            .fill(model.statusColor)
                            .frame(width: 7, height: 7)
                    }
                    Text(model.statusTitle)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.white.opacity(0.82))
                }
                .padding(.horizontal, 12)
                .frame(height: 32)
                .background(Capsule().fill(Color.white.opacity(0.06)))
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.09), lineWidth: 1))

                Button {
                    model.refresh()
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))
                .disabled(model.isBusy || model.isRefreshing)
                .opacity(model.isBusy || model.isRefreshing ? 0.5 : 1)
            }
        }
    }

    private var brandIcon: NSImage? {
        if let url = Bundle.main.url(forResource: "VPhoneFairPlay", withExtension: "icns") {
            return NSImage(contentsOf: url)
        }
        return NSImage(named: "VPhoneFairPlay")
    }

    private var selectedTab: WorkTab {
        WorkTab(rawValue: selectedTabRaw) ?? .decrypt
    }

    private var tabBar: some View {
        HStack {
            HStack(spacing: 4) {
                tabButton(.decrypt, title: "解密工作台", icon: "lock.shield.fill")
                tabButton(.download, title: "下载 IPA", icon: "arrow.down.circle.fill")
            }
            .padding(4)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color.white.opacity(0.045))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.075), lineWidth: 1)
            )

            Spacer()

            if selectedTab == .download, let ipatool = model.ipatool {
                Text("内置 ipatool · \(ipatool.version ?? "found")")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.34))
            }
        }
    }

    private func tabButton(_ tab: WorkTab, title: String, icon: String) -> some View {
        let active = selectedTab == tab
        return Button {
            withAnimation(.easeInOut(duration: 0.18)) {
                selectedTabRaw = tab.rawValue
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
                Text(title)
                    .font(.system(size: 12.5, weight: active ? .semibold : .medium, design: .rounded))
            }
            .foregroundStyle(active ? Color(red: 0.02, green: 0.07, blue: 0.12) : Color.white.opacity(0.64))
            .padding(.horizontal, 15)
            .frame(height: 32)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: active
                                ? [Color.vfpAccent, Color.vfpAccent.opacity(0.78)]
                                : [Color.clear, Color.clear],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            )
        }
        .buttonStyle(.plain)
    }

    private var leftColumn: some View {
        VStack(spacing: 16) {
            Panel("环境状态", icon: "cpu") {
                VStack(spacing: 10) {
                    StatusRow(label: "主机", value: hostSummary, state: .ok)
                    Divider().overlay(Color.white.opacity(0.06))
                    StatusRow(label: "FairPlay 恢复内核", value: fairPlayText, state: fairPlayState)
                    StatusRow(label: "Store Enrollment", value: enrollmentText, state: enrollmentState)
                    StatusRow(label: "ipatool", value: ipatoolText, state: ipatoolState)
                    StatusRow(label: "已保存模型", value: model.models.isEmpty ? "暂无" : "\(model.models.count) 个", state: model.models.isEmpty ? .idle : .ok)
                }
                if let error = model.doctorError {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundStyle(Color.vfpCoral)
                        .textSelection(.enabled)
                }
            }

            Panel("已恢复模型", icon: "key.horizontal.fill") {
                if model.models.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("还没有可用模型")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(.white.opacity(0.75))
                        Text("第一次运行时选择快照与加密 IPA，点击“恢复模型并解密”。完整验证通过后，模型会保存在本机。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.white.opacity(0.47))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                } else {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(Array(model.models.prefix(4).enumerated()), id: \.offset) { _, item in
                            HStack(alignment: .top, spacing: 9) {
                                Image(systemName: "key.fill")
                                    .font(.system(size: 10))
                                    .foregroundStyle(Color.vfpAccent)
                                    .padding(.top, 3)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.selectorID ?? "generic model")
                                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                        .foregroundStyle(.white.opacity(0.86))
                                    Text("v\(item.version) · \(shortDigest(item.sha256)) · \(item.bytes) bytes")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.white.opacity(0.42))
                                }
                                Spacer(minLength: 0)
                            }
                        }
                        if model.models.count > 4 {
                            Text("另有 \(model.models.count - 4) 个模型")
                                .font(.system(size: 11))
                                .foregroundStyle(.white.opacity(0.45))
                        }
                    }
                }
            }

            Panel("工作方式", icon: "info.circle") {
                VStack(alignment: .leading, spacing: 9) {
                    guideRow("1", "授权来自 Mac 本机 Store Enrollment，不依赖目标 App 在 Mac 上可运行。")
                    guideRow("2", "首次恢复必须用同一账号获取的加密 IPA 做完整校验，校验通过才保存模型。")
                    guideRow("3", "模型与该入册绑定；之后同入册 IPA 可在离线状态直接解密。")
                    Divider().overlay(Color.white.opacity(0.06))
                    Text("模型、快照与加密 IPA 都含私密账号/硬件材料，请保持 0600 并勿上传。")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.white.opacity(0.40))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var rightColumn: some View {
        VStack(spacing: 16) {
            Panel("1 · 授权快照", icon: "person.badge.key.fill") {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 11) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(Color.vfpAccent.opacity(0.13))
                                .frame(width: 40, height: 40)
                            Image(systemName: "doc.badge.gearshape")
                                .font(.system(size: 17, weight: .medium))
                                .foregroundStyle(Color.vfpAccent)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text(snapshotTitle)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(.white.opacity(0.92))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text(snapshotSubtitle.text)
                                .font(.system(size: 11))
                                .foregroundStyle(snapshotSubtitle.color)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                        Spacer(minLength: 8)
                        if let status = model.snapshotStatus {
                            badge(status.valid ? "有效" : "不可用", color: status.valid ? .vfpMint : .vfpCoral)
                        } else {
                            badge("未导出", color: .white.opacity(0.42))
                        }
                    }

                    HStack(spacing: 10) {
                        Button {
                            beginImport(.snapshot)
                        } label: {
                            Label("选择快照…", systemImage: "folder")
                        }
                        .buttonStyle(SecondaryButtonStyle())
                        .disabled(model.isBusy)

                        Button {
                            model.exportEnrollment()
                        } label: {
                            Label("导出本机 Enrollment…", systemImage: "lock.open")
                        }
                        .buttonStyle(SecondaryButtonStyle())
                        .disabled(model.isBusy)
                    }
                    .opacity(model.isBusy ? 0.55 : 1)

                    Text("“导出本机 Enrollment”会弹出 macOS 管理员授权窗口；只读取本机 Store Enrollment 并写入 0600 快照。")
                        .font(.system(size: 10.8))
                        .foregroundStyle(.white.opacity(0.40))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Panel("2 · 加密 IPA", icon: "shippingbox.fill") {
                VStack(alignment: .leading, spacing: 10) {
                    if let ipa = model.selectedIPA {
                        HStack(spacing: 12) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(Color.vfpViolet.opacity(0.15))
                                    .frame(width: 42, height: 42)
                                Image(systemName: "shippingbox.fill")
                                    .font(.system(size: 18))
                                    .foregroundStyle(Color.vfpViolet)
                            }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(ipa.lastPathComponent)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(.white.opacity(0.93))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("\(fileSize(ipa)) · 个性化加密 IPA（SC_Info/*.sinf）")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.white.opacity(0.52))
                                Text(ipa.deletingLastPathComponent().path)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.32))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            Spacer(minLength: 8)
                            Button("更换") { beginImport(.ipa) }
                                .buttonStyle(SecondaryButtonStyle(compact: true))
                                .disabled(model.isBusy)
                        }
                        .padding(12)
                        .background(dropBackground)
                    } else {
                        Button {
                            beginImport(.ipa)
                        } label: {
                            VStack(spacing: 7) {
                                Image(systemName: "arrow.down.doc.fill")
                                    .font(.system(size: 24, weight: .medium))
                                    .foregroundStyle(isDropTarget ? Color.vfpAccent : Color.white.opacity(0.42))
                                Text("拖入加密 .ipa，或点击选择")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(.white.opacity(0.82))
                                Text("需要包含个性化 SC_Info/*.sinf；下载请用同一 Apple ID 的 ipatool")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.white.opacity(0.42))
                            }
                            .frame(maxWidth: .infinity)
                            .frame(height: 102)
                            .background(dropBackground)
                        }
                        .buttonStyle(.plain)
                        .disabled(model.isBusy)
                    }
                }
                .onDrop(of: [UTType.fileURL.identifier], isTargeted: $isDropTarget) { providers in
                    guard let provider = providers.first else { return false }
                    _ = provider.loadObject(ofClass: URL.self) { url, _ in
                        guard let url else { return }
                        Task { @MainActor in
                            model.setIPA(url)
                        }
                    }
                    return true
                }
            }

            Panel("3 · 离线解密", icon: "bolt.shield.fill") {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .center, spacing: 20) {
                        Toggle(isOn: $model.stripAccountData) {
                            Text("移除账号数据（SC_Info / Apple ID 字段）")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.white.opacity(0.72))
                        }
                        .toggleStyle(.checkbox)
                        .tint(Color.vfpAccent)

                        Toggle(isOn: $model.overwriteExisting) {
                            Text("覆盖已有输出")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.white.opacity(0.72))
                        }
                        .toggleStyle(.checkbox)
                        .tint(Color.vfpAccent)

                        Spacer(minLength: 0)
                    }
                    .disabled(model.isBusy)

                    if model.isBusy {
                        HStack(spacing: 9) {
                            ProgressView()
                                .controlSize(.small)
                                .tint(Color.vfpAccent)
                            Text(model.busyTitle)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.white.opacity(0.82))
                            Spacer(minLength: 8)
                            Text(model.progressMessage)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.45))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color.vfpAccent.opacity(0.08)))
                    }

                    HStack(spacing: 10) {
                        Button {
                            model.unlockAndDecrypt()
                        } label: {
                            Label("恢复模型并解密", systemImage: "lock.open.fill")
                        }
                        .buttonStyle(PrimaryButtonStyle())
                        .disabled(!canUnlock || model.isBusy)
                        .opacity(canUnlock && !model.isBusy ? 1 : 0.42)

                        Button {
                            model.decryptOnly()
                        } label: {
                            Label("仅解密（已有模型）", systemImage: "bolt.fill")
                        }
                        .buttonStyle(SecondaryButtonStyle())
                        .disabled(!canDecryptOnly || model.isBusy)
                        .opacity(canDecryptOnly && !model.isBusy ? 1 : 0.42)
                    }

                    if let banner = model.banner {
                        BannerView(banner: banner)
                    }

                    if let decrypt = model.lastDecrypt, let output = model.lastOutput {
                        outputView(decrypt, output: output)
                    }
                }
            }

            if !model.progressLines.isEmpty {
                logPanel
            }
        }
    }

    private var downloadPanel: some View {
        Panel("搜索并下载（ipatool）", icon: "magnifyingglass") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    TextField("搜索 App 名称，例如 微信、CoatingApp", text: $model.searchQuery)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10)
                        .frame(height: 34)
                        .background(inputBackground)
                        .onSubmit { model.searchApps() }
                        .disabled(model.isBusy || model.isSearching)

                    Button {
                        model.searchApps()
                    } label: {
                        Label(model.isSearching ? "搜索中" : "搜索", systemImage: "magnifyingglass")
                    }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .disabled(model.isBusy || model.isSearching || model.ipatool == nil)
                }

                HStack(spacing: 8) {
                    TextField("或直接粘贴 Bundle ID，例如 com.example.coatingapp", text: $model.bundleIDInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10)
                        .frame(height: 34)
                        .background(inputBackground)
                        .onSubmit { model.downloadByBundleID() }
                        .disabled(model.isBusy)

                    Button {
                        model.downloadByBundleID()
                    } label: {
                        Label("下载", systemImage: "arrow.down.circle.fill")
                    }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .disabled(model.isBusy || model.ipatool == nil)
                }

                HStack(spacing: 7) {
                    Circle()
                        .fill(model.ipatoolAccount != nil ? Color.vfpMint : Color.vfpAmber)
                        .frame(width: 6, height: 6)
                    if model.ipatoolAccount != nil {
                        Text("沿用当前 ipatool 登录态与 App Store 许可证")
                            .font(.system(size: 10.8))
                            .foregroundStyle(.white.opacity(0.48))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    } else if model.ipatool != nil {
                        Text("ipatool 未登录：先在 ipatoolUI 完成登录，再点右上角「刷新」")
                            .font(.system(size: 10.8))
                            .foregroundStyle(Color.vfpAmber.opacity(0.82))
                    } else {
                        Text("未找到 ipatool：安装 majd/ipatool 或 ipatool-rs 后点「刷新」")
                            .font(.system(size: 10.8))
                            .foregroundStyle(Color.vfpAmber.opacity(0.82))
                    }
                    Spacer(minLength: 0)
                }

                if model.isSearching {
                    HStack(spacing: 8) {
                        ProgressView()
                            .controlSize(.small)
                            .tint(Color.vfpAccent)
                        Text("正在搜索 App Store…")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.white.opacity(0.60))
                    }
                }

                if let message = model.searchMessage {
                    Text(message)
                        .font(.system(size: 11.2))
                        .foregroundStyle(model.searchResults.isEmpty ? Color.vfpAmber.opacity(0.88) : .white.opacity(0.55))
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }

                if !model.searchResults.isEmpty {
                    VStack(spacing: 0) {
                        ForEach(Array(model.searchResults.prefix(8).enumerated()), id: \.element.id) { index, app in
                            if index > 0 {
                                Divider().overlay(Color.white.opacity(0.06))
                            }
                            HStack(spacing: 10) {
                                ZStack {
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(Color.vfpAccent.opacity(0.11))
                                        .frame(width: 32, height: 32)
                                    Image(systemName: "app.badge.fill")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Color.vfpAccent)
                                }
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(app.name)
                                        .font(.system(size: 12.5, weight: .semibold))
                                        .foregroundStyle(.white.opacity(0.92))
                                        .lineLimit(1)
                                    Text(app.bundleID)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.white.opacity(0.42))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    HStack(spacing: 6) {
                                        if let version = app.version, !version.isEmpty {
                                            Text("v\(version)")
                                        }
                                        if let price = app.price, price > 0 {
                                            Text("付费")
                                        } else {
                                            Text("免费")
                                        }
                                    }
                                    .font(.system(size: 10))
                                    .foregroundStyle(.white.opacity(0.34))
                                }
                                Spacer(minLength: 8)
                                Button {
                                    model.downloadApp(app)
                                } label: {
                                    Label("下载", systemImage: "arrow.down.circle")
                                }
                                .buttonStyle(SecondaryButtonStyle(compact: true))
                                .disabled(model.isBusy || model.isSearching || model.ipatoolAccount == nil)
                            }
                            .padding(.vertical, 8)
                        }
                    }
                    .padding(.horizontal, 10)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color.black.opacity(0.16))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.07), lineWidth: 1)
                    )
                }

                HStack(spacing: 8) {
                    Toggle(isOn: $model.autoDecryptAfterDownload) {
                        Text("下载完成后自动用已有模型解密")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.white.opacity(0.72))
                    }
                    .toggleStyle(.checkbox)
                    .tint(Color.vfpAccent)
                    .disabled(model.isBusy)

                    Spacer(minLength: 8)
                    Text("下载到 VFP downloads/ · 0600")
                        .font(.system(size: 10.2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.32))
                }

                Text("搜索/下载使用本机 ipatool 的登录状态；首次登录和 2FA 在 ipatoolUI 或终端完成一次即可。遇到 Apple storefront 偶发失败会自动重试。")
                    .font(.system(size: 10.4))
                    .foregroundStyle(.white.opacity(0.36))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var inputBackground: some View {
        RoundedRectangle(cornerRadius: 9, style: .continuous)
            .fill(Color.white.opacity(0.055))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
    }

    private var downloadPage: some View {
        VStack(spacing: 16) {
            HStack(spacing: 13) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color.vfpAccent.opacity(0.22), Color.vfpViolet.opacity(0.16)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 44, height: 44)
                    Image(systemName: "arrow.down.circle.fill")
                        .font(.system(size: 21, weight: .semibold))
                        .foregroundStyle(Color.vfpAccent)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("下载加密 IPA")
                        .font(.system(size: 18, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                    Text("在 App 内搜索 App Store，或直接粘贴 Bundle ID。下载使用随 App 打包的修复版 ipatool，并自动沿用当前登录状态。")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.white.opacity(0.48))
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                if let account = model.ipatoolAccount {
                    badge("已登录 · \(maskedAccount(account.email))", color: .vfpMint)
                } else {
                    badge("ipatool 未登录", color: .vfpAmber)
                }
            }

            downloadPanel

            if model.isBusy || model.banner != nil || model.lastDecrypt != nil {
                Panel("下载 / 解密状态", icon: "waveform.path.ecg") {
                    VStack(alignment: .leading, spacing: 12) {
                        if model.isBusy {
                            busyIndicator
                        }
                        if let banner = model.banner {
                            BannerView(banner: banner)
                        }
                        if let decrypt = model.lastDecrypt, let output = model.lastOutput {
                            outputView(decrypt, output: output)
                        }
                    }
                }
            }

            recentDownloadsPanel

            if !model.progressLines.isEmpty {
                logPanel
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var busyIndicator: some View {
        HStack(spacing: 9) {
            ProgressView()
                .controlSize(.small)
                .tint(Color.vfpAccent)
            Text(model.busyTitle)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.white.opacity(0.82))
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 8)
            Text(model.progressMessage)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(.white.opacity(0.45))
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.horizontal, 12)
        .frame(height: 36)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.vfpAccent.opacity(0.08)))
    }

    private var recentDownloadsPanel: some View {
        Panel("最近下载", icon: "tray.and.arrow.down.fill") {
            if model.recentDownloads.isEmpty {
                Text("还没有下载过 IPA。下载完成后会出现在这里，可以直接一键交给已有模型解密。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.white.opacity(0.45))
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(model.recentDownloads.prefix(8).enumerated()), id: \.element.id) { index, item in
                        if index > 0 {
                            Divider().overlay(Color.white.opacity(0.06))
                        }
                        HStack(spacing: 10) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(Color.vfpViolet.opacity(0.14))
                                    .frame(width: 32, height: 32)
                                Image(systemName: "shippingbox.fill")
                                    .font(.system(size: 12))
                                    .foregroundStyle(Color.vfpViolet)
                            }
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.url.lastPathComponent)
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(.white.opacity(0.90))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("\(sizeLabel(item.bytes)) · \(item.modified.formatted(date: .numeric, time: .shortened))")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.42))
                            }
                            Spacer(minLength: 8)
                            Button {
                                useRecentDownload(item)
                            } label: {
                                Label(model.models.isEmpty ? "选用" : "解密", systemImage: "bolt.fill")
                            }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .disabled(model.isBusy)

                            Button {
                                NSWorkspace.shared.activateFileViewerSelecting([item.url])
                            } label: {
                                Image(systemName: "folder")
                            }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .disabled(model.isBusy)
                        }
                        .padding(.vertical, 8)
                    }
                }
            }
        }
    }

    private func useRecentDownload(_ item: DownloadedIPA) {
        model.setIPA(item.url)
        if !model.models.isEmpty {
            model.decryptOnly()
        } else {
            selectedTabRaw = WorkTab.decrypt.rawValue
        }
    }

    private func sizeLabel(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    private var logPanel: some View {
        Panel("运行日志", icon: "terminal.fill") {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(Array(model.progressLines.enumerated()), id: \.offset) { index, line in
                            Text(line)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.58))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(index)
                        }
                    }
                    .padding(9)
                }
                .frame(maxHeight: 126)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color.black.opacity(0.24))
                )
                .onChange(of: model.progressLines.count) { _, newValue in
                    guard newValue > 0 else { return }
                    withAnimation(.easeOut(duration: 0.12)) {
                        proxy.scrollTo(newValue - 1, anchor: .bottom)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func outputView(_ decrypt: DecryptSummary, output: URL) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(Color.vfpMint)
                Text("解密产物")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.white.opacity(0.92))
                Spacer()
                if decrypt.plaintextVerified {
                    badge("明文校验通过", color: .vfpMint)
                } else {
                    badge("无全量页哈希", color: .vfpAmber)
                }
            }

            Text(output.path)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(.white.opacity(0.60))
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)

            HStack(spacing: 16) {
                outputStat("镜像", "\(decrypt.encryptedImages)")
                outputStat("页", "\(decrypt.decryptedPages)")
                outputStat("SHA-256", shortDigest(decrypt.outputSHA256))
                if let stripped = decrypt.accountDataStripped, stripped {
                    outputStat("账号数据", "已清理")
                }
            }

            HStack(spacing: 8) {
                Button {
                    model.revealOutput()
                } label: {
                    Label("在 Finder 中显示", systemImage: "folder")
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))

                Button {
                    model.openReport()
                } label: {
                    Label("打开报告", systemImage: "doc.text")
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))
                .disabled(model.lastReport == nil)

                Button {
                    model.copyOutputPath()
                } label: {
                    Label("复制路径", systemImage: "doc.on.doc")
                }
                .buttonStyle(SecondaryButtonStyle(compact: true))
                Spacer(minLength: 0)
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.vfpMint.opacity(0.065))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.vfpMint.opacity(0.20), lineWidth: 1)
        )
    }

    private func outputStat(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.system(size: 9.5, weight: .medium))
                .foregroundStyle(.white.opacity(0.38))
            Text(value)
                .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                .foregroundStyle(.white.opacity(0.80))
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.fill")
                .font(.system(size: 10))
                .foregroundStyle(Color.vfpAccent.opacity(0.8))
            Text("模型与快照属于私密材料：保持 0600 · 不上传 · 不分享 · 仅处理你有权使用的 App")
                .font(.system(size: 10.5))
                .foregroundStyle(.white.opacity(0.36))
            Spacer()
            Text("vfp \(VFPVersion.short) · 内核 UnfairPlay (MIT)")
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(.white.opacity(0.30))
        }
    }

    // MARK: - Derived UI state

    private var canUnlock: Bool {
        model.activeSnapshotURL != nil && model.selectedIPA != nil && (model.snapshotStatus?.valid ?? false)
    }

    private var canDecryptOnly: Bool {
        model.selectedIPA != nil && !model.models.isEmpty
    }

    private var hostSummary: String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif
        return "macOS \(version.majorVersion).\(version.minorVersion) · \(arch)"
    }

    private var fairPlayText: String {
        guard let support = model.doctorReport?.host?.enrollmentSupport else { return "检测中" }
        if support.endToEndDecryption == true { return "已端到端验证" }
        if support.recovery == true { return "候选可恢复" }
        return "当前构建未映射"
    }

    private var fairPlayState: StatusRow.State {
        guard let support = model.doctorReport?.host?.enrollmentSupport else { return .idle }
        if support.endToEndDecryption == true { return .ok }
        if support.recovery == true { return .warn }
        return .bad
    }

    private var enrollmentText: String {
        if let status = model.snapshotStatus {
            return status.valid ? "快照有效" : "快照不可用"
        }
        if model.doctorReport?.host?.stateAccessible == true { return "本机可读" }
        return "待导出快照"
    }

    private var enrollmentState: StatusRow.State {
        if let status = model.snapshotStatus {
            return status.valid ? .ok : .bad
        }
        if model.doctorReport?.host?.stateAccessible == true { return .ok }
        return .warn
    }

    private var ipatoolText: String {
        guard model.ipatool != nil else { return "未找到" }
        return model.ipatoolAccount != nil ? "已登录" : "未登录"
    }

    private var ipatoolState: StatusRow.State {
        guard model.ipatool != nil else { return .warn }
        return model.ipatoolAccount != nil ? .ok : .warn
    }

    private var snapshotTitle: String {
        guard let url = model.activeSnapshotURL else { return "尚未导出 Enrollment 快照" }
        let prefix = model.selectedSnapshot == nil ? "最新快照 · " : ""
        return prefix + url.lastPathComponent
    }

    private var snapshotSubtitle: (text: String, color: Color) {
        if let status = model.snapshotStatus {
            if status.valid, let info = status.info {
                return ("有效 · build \(info.buildVersion) · SDB \(info.sdbBytes) 字节", .white.opacity(0.52))
            }
            return ("无法使用：\(status.error ?? "未知错误")", Color.vfpCoral)
        }
        if model.activeSnapshotURL == nil {
            return ("需要先建立 Mac App Store 入册并导出一次快照", .white.opacity(0.42))
        }
        return ("正在检查快照…", .white.opacity(0.42))
    }

    private var dropBackground: some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(isDropTarget ? Color.vfpAccent.opacity(0.10) : Color.white.opacity(0.032))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(
                        isDropTarget ? Color.vfpAccent.opacity(0.8) : Color.white.opacity(0.09),
                        style: StrokeStyle(lineWidth: 1, dash: [5, 4])
                    )
            )
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Capsule().fill(color.opacity(0.12)))
            .overlay(Capsule().strokeBorder(color.opacity(0.22), lineWidth: 1))
            .fixedSize()
    }

    private func guideRow(_ index: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 9) {
            Text(index)
                .font(.system(size: 10, weight: .bold, design: .rounded))
                .foregroundStyle(Color.vfpBgTop)
                .frame(width: 18, height: 18)
                .background(Circle().fill(Color.vfpAccent.opacity(0.9)))
            Text(text)
                .font(.system(size: 11.2))
                .foregroundStyle(.white.opacity(0.58))
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func fileSize(_ url: URL) -> String {
        guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return "未知大小" }
        return ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
    }

    private func shortDigest(_ value: String) -> String {
        value.count <= 12 ? value : String(value.prefix(12))
    }

    private func maskedAccount(_ value: String) -> String {
        let parts = value.split(separator: "@", maxSplits: 1).map(String.init)
        if parts.count == 2 {
            let prefix = parts[0].prefix(2)
            return "\(prefix)***@\(parts[1])"
        }
        if value.count >= 6 {
            return String(value.prefix(3)) + "****" + String(value.suffix(2))
        }
        return "已登录账号"
    }
}
