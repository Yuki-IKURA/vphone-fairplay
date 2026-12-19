import CUnfairPlay
import Darwin
import Foundation

public typealias ProgressHandler = (String) -> Void

private final class ProgressBox {
    let handler: ProgressHandler

    init(_ handler: @escaping ProgressHandler) {
        self.handler = handler
    }
}

/// Swift facade over the statically linked FairPlay recovery engine.
public final class VFPEngine: @unchecked Sendable {
    private let decoder = JSONDecoder()

    public init() {}

    public var coreVersion: String {
        guard let pointer = ufp_bridge_version() else { return "unknown" }
        defer { ufp_free(pointer) }
        return String(cString: pointer)
    }

    private func dup(_ value: String?) -> UnsafeMutablePointer<CChar>? {
        guard let value, !value.isEmpty else { return nil }
        return strdup(value)
    }

    private func consume(_ pointer: UnsafeMutablePointer<CChar>?) throws -> BridgeEnvelope {
        guard let pointer else {
            throw VFPError.bridge("FairPlay 内核没有返回数据")
        }
        defer { ufp_free(pointer) }
        let text = String(cString: pointer)
        do {
            let envelope = try decoder.decode(BridgeEnvelope.self, from: Data(text.utf8))
            guard envelope.ok else {
                throw VFPError.bridge(envelope.error ?? "FairPlay 内核返回未知错误")
            }
            return envelope
        } catch let error as VFPError {
            throw error
        } catch {
            let prefix = String(text.prefix(600))
            throw VFPError.bridge("无法解析 FairPlay 内核响应: \(error.localizedDescription) [\(prefix)]")
        }
    }

    public func doctor(ipa: String?, model: String?) throws -> DoctorReport {
        let ipaC = dup(ipa)
        let modelC = dup(model)
        defer {
            free(ipaC)
            free(modelC)
        }
        let envelope = try consume(ufp_call_doctor(ipaC, modelC))
        guard let report = envelope.doctor else {
            throw VFPError.bridge("诊断响应缺少 doctor 字段")
        }
        return report
    }

    /// Exercises the progress callback ABI without touching FairPlay state.
    public func probeProgressCallback(_ handler: @escaping ProgressHandler) {
        let box = ProgressBox(handler)
        let context = Unmanaged.passUnretained(box).toOpaque()
        let callback: ufp_progress_cb = { line, rawContext in
            guard let line, let rawContext else { return }
            let text = String(cString: line)
            Unmanaged<ProgressBox>.fromOpaque(rawContext).takeUnretainedValue().handler(text)
        }
        withExtendedLifetime(box) {
            ufp_progress_probe(callback, context)
        }
    }

    public func models(modelPath: String) throws -> (models: [ModelInfo], errors: [String]) {
        let pathC = dup(modelPath)
        defer { free(pathC) }
        let envelope = try consume(ufp_call_models(pathC))
        return (envelope.models ?? [], envelope.errors ?? [])
    }

    public func snapshotInfo(path: String) throws -> SnapshotInfo {
        let pathC = dup(path)
        defer { free(pathC) }
        let envelope = try consume(ufp_call_snapshot_info(pathC))
        guard let info = envelope.snapshot else {
            throw VFPError.bridge("快照响应缺少 snapshot 字段")
        }
        return info
    }

    public func exportEnrollment(
        output: String,
        systemState: String? = nil,
        sharedState: String? = nil,
        iomac: String? = nil,
        interfaceName: String? = nil,
        productVersion: String? = nil,
        buildVersion: String? = nil
    ) throws -> ExportSummary {
        let outputC = dup(output)
        let systemC = dup(systemState)
        let sharedC = dup(sharedState)
        let iomacC = dup(iomac)
        let interfaceC = dup(interfaceName)
        let productC = dup(productVersion)
        let buildC = dup(buildVersion)
        defer {
            free(outputC)
            free(systemC)
            free(sharedC)
            free(iomacC)
            free(interfaceC)
            free(productC)
            free(buildC)
        }
        let envelope = try consume(ufp_call_export(outputC, systemC, sharedC, iomacC, interfaceC, productC, buildC))
        guard let summary = envelope.export else {
            throw VFPError.bridge("导出响应缺少 export 字段")
        }
        return summary
    }

    public func setup(
        app: String? = nil,
        snapshot: String? = nil,
        ipa: String? = nil,
        modelDirectory: String,
        interfaceName: String = "en0",
        keepWork: Bool = false,
        progress: ProgressHandler? = nil
    ) throws -> SetupSummary {
        let appC = dup(app)
        let snapshotC = dup(snapshot)
        let ipaC = dup(ipa)
        let modelC = dup(modelDirectory)
        let interfaceC = dup(interfaceName)
        defer {
            free(appC)
            free(snapshotC)
            free(ipaC)
            free(modelC)
            free(interfaceC)
        }

        let pointer: UnsafeMutablePointer<CChar>?
        if let progress {
            let box = ProgressBox(progress)
            let context = Unmanaged.passUnretained(box).toOpaque()
            let callback: ufp_progress_cb = { line, rawContext in
                guard let line, let rawContext else { return }
                let text = String(cString: line)
                let retained = Unmanaged<ProgressBox>.fromOpaque(rawContext).takeUnretainedValue()
                retained.handler(text)
            }
            pointer = withExtendedLifetime(box) {
                ufp_call_setup(appC, snapshotC, ipaC, modelC, interfaceC, keepWork ? 1 : 0, callback, context)
            }
        } else {
            pointer = ufp_call_setup(appC, snapshotC, ipaC, modelC, interfaceC, keepWork ? 1 : 0, nil, nil)
        }

        let envelope = try consume(pointer)
        guard let summary = envelope.setup else {
            throw VFPError.bridge("恢复响应缺少 setup 字段")
        }
        return summary
    }

    public func decrypt(
        input: String,
        output: String,
        report: String,
        model: String,
        force: Bool = false,
        stripAccountData: Bool = false
    ) throws -> DecryptSummary {
        let inputC = dup(input)
        let outputC = dup(output)
        let reportC = dup(report)
        let modelC = dup(model)
        defer {
            free(inputC)
            free(outputC)
            free(reportC)
            free(modelC)
        }
        let envelope = try consume(
            ufp_call_decrypt(inputC, outputC, reportC, modelC, force ? 1 : 0, stripAccountData ? 1 : 0)
        )
        guard let summary = envelope.decrypt else {
            throw VFPError.bridge("解密响应缺少 decrypt 字段")
        }
        return summary
    }

    public func verify(input: String, model: String) throws -> DecryptSummary {
        let fm = FileManager.default
        let directory = fm.temporaryDirectory.appendingPathComponent("vfp-verify-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: directory) }
        return try decrypt(
            input: input,
            output: directory.appendingPathComponent("verify.decrypted.ipa").path,
            report: directory.appendingPathComponent("verify.decrypted.json").path,
            model: model
        )
    }

    public func prepareMacOS(
        input: String,
        output: String,
        model: String? = nil,
        credential: String? = nil,
        force: Bool = false
    ) throws -> PrepareSummary {
        let inputC = dup(input)
        let outputC = dup(output)
        let modelC = dup(model)
        let credentialC = dup(credential)
        defer {
            free(inputC)
            free(outputC)
            free(modelC)
            free(credentialC)
        }
        let envelope = try consume(
            ufp_call_prepare_macos(inputC, outputC, modelC, credentialC, force ? 1 : 0)
        )
        guard let summary = envelope.prepare else {
            throw VFPError.bridge("转换响应缺少 prepare 字段")
        }
        return summary
    }

    public func convertDecryptedToMacApp(input: String, output: String) throws -> ConvertSummary {
        let inputC = dup(input)
        let outputC = dup(output)
        defer {
            free(inputC)
            free(outputC)
        }
        let envelope = try consume(ufp_call_convert_decrypted(inputC, outputC))
        guard let summary = envelope.convert else {
            throw VFPError.bridge("转换响应缺少 convert 字段")
        }
        return summary
    }
}
