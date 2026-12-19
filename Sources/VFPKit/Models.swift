import Foundation

public struct BridgeEnvelope: Codable, Sendable {
    public let ok: Bool
    public let error: String?
    public let doctor: DoctorReport?
    public let models: [ModelInfo]?
    public let errors: [String]?
    public let snapshot: SnapshotInfo?
    public let export: ExportSummary?
    public let setup: SetupSummary?
    public let decrypt: DecryptSummary?
    public let prepare: PrepareSummary?
    public let convert: ConvertSummary?
}

public struct EnrollmentSupport: Codable, Sendable {
    public let profile: String?
    public let build: String?
    public let status: String?
    public let validationBasis: String?
    public let recovery: Bool?
    public let endToEndDecryption: Bool?

    enum CodingKeys: String, CodingKey {
        case profile, build, status, recovery
        case validationBasis = "validation_basis"
        case endToEndDecryption = "end_to_end_decryption"
    }
}

public struct HostDiagnostic: Codable, Sendable {
    public let productVersion: String?
    public let buildVersion: String?
    public let fairplaydSHA256: String?
    public let enrollmentSupport: EnrollmentSupport?
    public let stateAccessible: Bool?
    public let stateFiles: Int?
    public let hardwareIomacPresent: Bool?

    enum CodingKeys: String, CodingKey {
        case productVersion = "product_version"
        case buildVersion = "build_version"
        case fairplaydSHA256 = "fairplayd_sha256"
        case enrollmentSupport = "enrollment_support"
        case stateAccessible = "state_accessible"
        case stateFiles = "state_files"
        case hardwareIomacPresent = "hardware_iomac_present"
    }
}

public struct SINFDiagnosticWire: Codable, Sendable {
    public let path: String?
    public let error: String?
    public let sha256: String?
    public let bytes: Int?
    public let selectorID: String?
    public let privateBytes: Int?
    public let rightsBytes: Int?
    public let atoms: [String]?
    public let currentLayout: Bool?
    public let legacyMarkers: Bool?

    enum CodingKeys: String, CodingKey {
        case path, error, sha256, bytes, atoms
        case selectorID = "selector_id"
        case privateBytes = "private_bytes"
        case rightsBytes = "rights_bytes"
        case currentLayout = "current_layout"
        case legacyMarkers = "legacy_markers"
    }
}

public struct ModelInfo: Codable, Sendable {
    public let path: String
    public let sha256: String
    public let bytes: Int
    public let version: UInt32
    public let modelIdentitySHA256: String
    public let selectorID: String?

    enum CodingKeys: String, CodingKey {
        case path, sha256, bytes, version
        case modelIdentitySHA256 = "model_identity_sha256"
        case selectorID = "selector_id"
    }
}

public struct DoctorReport: Codable, Sendable {
    public let schema: String?
    public let createdAt: String?
    public let ready: Bool
    public let decryptReady: Bool
    public let host: HostDiagnostic?
    public let sinf: [SINFDiagnosticWire]?
    public let models: [ModelInfo]?
    public let compatibleModel: String?
    public let checks: [String: Bool]
    public let errors: [String]?
    public let warnings: [String]?
    public let nextActions: [String]?

    enum CodingKeys: String, CodingKey {
        case schema, ready, host, sinf, models, checks, errors, warnings
        case createdAt = "created_at"
        case decryptReady = "decrypt_ready"
        case compatibleModel = "compatible_model"
        case nextActions = "next_actions"
    }
}

public struct SnapshotInfo: Codable, Sendable {
    public let productVersion: String
    public let buildVersion: String
    public let sdbBytes: Int

    enum CodingKeys: String, CodingKey {
        case productVersion = "product_version"
        case buildVersion = "build_version"
        case sdbBytes = "sdb_bytes"
    }
}

public struct SnapshotStatusJSON: Codable, Sendable {
    public let path: String
    public let valid: Bool
    public let info: SnapshotInfo?
    public let error: String?

    public init(path: String, valid: Bool, info: SnapshotInfo?, error: String?) {
        self.path = path
        self.valid = valid
        self.info = info
        self.error = error
    }
}

public struct ExportSummary: Codable, Sendable {
    public let schema: String?
    public let success: Bool?
    public let snapshot: String?
    public let build: String?
    public let containerAuthenticated: Bool?
    public let modelValidated: Bool?
    public let warning: String?

    enum CodingKeys: String, CodingKey {
        case schema, success, snapshot, build, warning
        case containerAuthenticated = "container_authenticated"
        case modelValidated = "model_validated"
    }
}

public struct SetupSummary: Codable, Sendable {
    public let schema: String?
    public let success: Bool?
    public let decryptedIPASHA256: String?
    public let encryptedImages: Int?
    public let decryptedPages: Int?
    public let plaintextVerified: Bool?
    public let validationSource: String?
    public let warning: String?
    public let selector: String?
    public let model: String?
    public let modelDirectory: String?
    public let modelSHA256: String?
    public let modelReused: Bool?
    public let workDirectory: String?

    enum CodingKeys: String, CodingKey {
        case schema, success, selector, model, warning
        case decryptedIPASHA256 = "decrypted_ipa_sha256"
        case encryptedImages = "encrypted_images"
        case decryptedPages = "decrypted_pages"
        case plaintextVerified = "plaintext_verified"
        case validationSource = "validation_source"
        case modelDirectory = "model_directory"
        case modelSHA256 = "model_sha256"
        case modelReused = "model_reused"
        case workDirectory = "work_directory"
    }
}

public struct DecryptSummary: Codable, Sendable {
    public let outputPath: String
    public let outputSHA256: String
    public let reportPath: String
    public let encryptedImages: Int
    public let decryptedPages: Int
    public let plaintextVerified: Bool
    public let logicalKeySHA256: String?
    public let logicalKeySHA256BySinf: [String: String]?
    public let accountDataStripped: Bool?
    public let removedLicenseFiles: Int?
    public let removedMetadataFields: Int?

    enum CodingKeys: String, CodingKey {
        case outputPath = "output_path"
        case outputSHA256 = "output_sha256"
        case reportPath = "report_path"
        case encryptedImages = "encrypted_images"
        case decryptedPages = "decrypted_pages"
        case plaintextVerified = "plaintext_verified"
        case logicalKeySHA256 = "logical_key_sha256"
        case logicalKeySHA256BySinf = "logical_key_sha256_by_sinf"
        case accountDataStripped = "account_data_stripped"
        case removedLicenseFiles = "removed_license_files"
        case removedMetadataFields = "removed_metadata_fields"
    }
}

public struct PrepareRecord: Codable, Sendable {
    public let path: String
    public let replicatedFrom: String?
    public let inputBytes: Int
    public let outputBytes: Int
    public let originalMode: UInt32?
    public let convertedMode: UInt32?
    public let namedRightsPreserved: Int?
    public let rightsSuffixRemovedBytes: Int?
    public let privateKeyMaterialPreserved: Bool?

    enum CodingKeys: String, CodingKey {
        case path
        case replicatedFrom = "replicated_from"
        case inputBytes = "input_bytes"
        case outputBytes = "output_bytes"
        case originalMode = "original_mode"
        case convertedMode = "converted_mode"
        case namedRightsPreserved = "named_rights_preserved"
        case rightsSuffixRemovedBytes = "rights_suffix_removed_bytes"
        case privateKeyMaterialPreserved = "private_key_material_preserved"
    }
}

public struct PrepareSummary: Codable, Sendable {
    public let schema: String?
    public let outputPath: String
    public let inputSHA256: String?
    public let outputSHA256: String?
    public let records: [PrepareRecord]?
    public let machOModified: Bool?

    enum CodingKeys: String, CodingKey {
        case schema, records
        case outputPath = "output_path"
        case inputSHA256 = "input_sha256"
        case outputSHA256 = "output_sha256"
        case machOModified = "mach_o_modified"
    }
}

public struct ConvertSummary: Codable, Sendable {
    public let outputPath: String
    public let convertedImages: Int
    public let signatureVerified: Bool
    public let runtimeVerified: Bool

    enum CodingKeys: String, CodingKey {
        case outputPath = "output_path"
        case convertedImages = "converted_images"
        case signatureVerified = "signature_verified"
        case runtimeVerified = "runtime_verified"
    }
}
