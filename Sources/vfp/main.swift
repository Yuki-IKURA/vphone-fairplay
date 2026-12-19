import Darwin
import Foundation
import VFPKit

let rawArguments = Array(CommandLine.arguments.dropFirst())

func printTopLevelVersion(jsonMode: Bool) throws {
    let engine = VFPEngine()
    if jsonMode {
        try emitJSON(
            VersionOutput(
                ok: true,
                name: "vfp",
                version: VFPVersion.short,
                core: engine.coreVersion
            )
        )
    } else {
        writeStdout("vfp \(VFPVersion.short)\n")
        writeStdout("core: \(engine.coreVersion)\n")
        writeStdout("platform: macOS Apple silicon\n")
    }
}

if rawArguments.isEmpty {
    writeStdout(generalHelp())
    exit(0)
}

let topCommand = rawArguments[0]
let rest = Array(rawArguments.dropFirst())

if topCommand == "--help" || topCommand == "-h" || topCommand == "help" {
    writeStdout(helpText(for: rest.first))
    exit(0)
}

if topCommand == "--version" || topCommand == "-V" {
    do {
        try printTopLevelVersion(jsonMode: false)
        exit(0)
    } catch {
        writeStderr("错误: \(error.localizedDescription)\n")
        exit(1)
    }
}

if topCommand == "version" {
    if hasHelpFlag(rest) {
        writeStdout("vfp version [--json]\n")
        exit(0)
    }
    do {
        try printTopLevelVersion(jsonMode: wantsJSON(rest))
        exit(0)
    } catch {
        writeStderr("错误: \(error.localizedDescription)\n")
        exit(1)
    }
}

if let help = commandHelps[topCommand], hasHelpFlag(rest) {
    writeStdout(commandHelpText(help))
    exit(0)
}

guard commandHelps[topCommand] != nil else {
    let message = "未知命令: \(topCommand)"
    if wantsJSON(rest) {
        try? emitJSON(ErrorOutput(message))
    } else {
        writeStderr(Term.red("错误: ", tty: Term.stderrIsTTY) + message + "\n运行 vfp help 查看全部命令。\n")
    }
    exit(2)
}

let env = VFPEnvironment.detect()
let engine = VFPEngine()

do {
    let status: Int32
    switch topCommand {
    case "doctor":
        status = try runDoctor(raw: rest, env: env, engine: engine)
    case "models":
        status = try runModels(raw: rest, env: env, engine: engine)
    case "inspect":
        status = try runInspect(raw: rest, env: env, engine: engine)
    case "fetch":
        status = try runFetch(raw: rest, env: env, engine: engine)
    case "export":
        status = try runExport(raw: rest, env: env, engine: engine)
    case "unlock":
        status = try runUnlock(raw: rest, env: env, engine: engine)
    case "setup":
        status = try runSetup(raw: rest, env: env, engine: engine)
    case "decrypt":
        status = try runDecrypt(raw: rest, env: env, engine: engine)
    case "verify":
        status = try runVerify(raw: rest, env: env, engine: engine)
    case "batch":
        status = try runBatch(raw: rest, env: env, engine: engine)
    case "run":
        status = try runPipeline(raw: rest, env: env, engine: engine)
    case "convert-macos":
        status = try runConvertMacOS(raw: rest, env: env, engine: engine)
    case "prepare-macos":
        status = try runPrepareMacOS(raw: rest, env: env, engine: engine)
    default:
        throw VFPError.usage("未知命令: \(topCommand)")
    }
    exit(status)
} catch {
    let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    if wantsJSON(rest) {
        try? emitJSON(ErrorOutput(message))
    } else {
        writeStderr("\n" + Term.red("错误: ", tty: Term.stderrIsTTY) + message + "\n\n")
    }
    exit(1)
}
