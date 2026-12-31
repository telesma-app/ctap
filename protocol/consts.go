package protocol

//go:generate go tool stringer -type=Command,ClientPINSubCommand,BioEnrollmentSubCommand,CredentialManagementSubCommand,ConfigSubCommand -output=consts_string.go
type Command byte

const (
	AuthenticatorMakeCredential                Command = 0x01
	AuthenticatorGetAssertion                  Command = 0x02
	AuthenticatorGetNextAssertion              Command = 0x08
	AuthenticatorGetInfo                       Command = 0x04
	AuthenticatorClientPIN                     Command = 0x06
	AuthenticatorReset                         Command = 0x07
	AuthenticatorBioEnrollment                 Command = 0x09
	AuthenticatorCredentialManagement          Command = 0x0a
	AuthenticatorSelection                     Command = 0x0b
	AuthenticatorLargeBlobs                    Command = 0x0c
	AuthenticatorConfig                        Command = 0x0d
	PrototypeAuthenticatorBioEnrollment        Command = 0x40
	PrototypeAuthenticatorCredentialManagement Command = 0x41
)

// IsVendor reports whether c is in the vendor range, which includes the prototypes.
func (c Command) IsVendor() bool {
	return c >= 0x40 && c <= 0xbf
}

type ClientPINSubCommand byte

const (
	ClientPINSubCommandGetPINRetries ClientPINSubCommand = iota + 1
	ClientPINSubCommandGetKeyAgreement
	ClientPINSubCommandSetPIN
	ClientPINSubCommandChangePIN
	ClientPINSubCommandGetPinToken
	ClientPINSubCommandGetPinUvAuthTokenUsingUvWithPermissions
	ClientPINSubCommandGetUVRetries
	_
	ClientPINSubCommandGetPinUvAuthTokenUsingPinWithPermissions
)

type BioEnrollmentSubCommand byte

const (
	BioEnrollmentSubCommandEnrollBegin BioEnrollmentSubCommand = iota + 1
	BioEnrollmentSubCommandEnrollCaptureNextSample
	BioEnrollmentSubCommandCancelCurrentEnrollment
	BioEnrollmentSubCommandEnumerateEnrollments
	BioEnrollmentSubCommandSetFriendlyName
	BioEnrollmentSubCommandRemoveEnrollment
	BioEnrollmentSubCommandGetFingerprintSensorInfo
)

type BioModality uint

// CTAP 2.3 §6.7 authenticatorBioEnrollment:
// https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#authenticatorBioEnrollment
const (
	BioModalityFingerprint BioModality = iota + 1
)

// LastEnrollSampleStatus is an authenticator's fingerprint enrollment feedback.
type LastEnrollSampleStatus uint

// CTAP 2.3 §6.7 authenticatorBioEnrollment, lastEnrollSampleStatus types:
// https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#authenticatorBioEnrollment
const (
	LastEnrollSampleStatusFingerprintGood LastEnrollSampleStatus = iota
	LastEnrollSampleStatusFingerprintTooHigh
	LastEnrollSampleStatusFingerprintTooLow
	LastEnrollSampleStatusFingerprintTooLeft
	LastEnrollSampleStatusFingerprintTooRight
	LastEnrollSampleStatusFingerprintTooFast
	LastEnrollSampleStatusFingerprintTooSlow
	LastEnrollSampleStatusFingerprintPoorQuality
	LastEnrollSampleStatusFingerprintTooSkewed
	LastEnrollSampleStatusFingerprintTooShort
	LastEnrollSampleStatusFingerprintMergeFailure
	LastEnrollSampleStatusFingerprintExists
	_
	LastEnrollSampleStatusNoUserActivity
	LastEnrollSampleStatusNoUserPresenceTransition
)

type CredentialManagementSubCommand byte

const (
	CredentialManagementSubCommandGetCredsMetadata CredentialManagementSubCommand = iota + 1
	CredentialManagementSubCommandEnumerateRPsBegin
	CredentialManagementSubCommandEnumerateRPsGetNextRP
	CredentialManagementSubCommandEnumerateCredentialsBegin
	CredentialManagementSubCommandEnumerateCredentialsGetNextCredential
	CredentialManagementSubCommandDeleteCredential
	CredentialManagementSubCommandUpdateUserInformation
)

type ConfigSubCommand uint

const (
	ConfigSubCommandEnableEnterpriseAttestation ConfigSubCommand = iota + 1
	ConfigSubCommandToggleAlwaysUv
	ConfigSubCommandSetMinPINLength
	ConfigSubCommandEnableLongTouchForReset
	ConfigSubCommandVendorPrototype ConfigSubCommand = 0xff
)

type Option string

const (
	OptionPlatformDevice                         Option = "plat"
	OptionResidentKeys                           Option = "rk"
	OptionClientPIN                              Option = "clientPin"
	OptionUserPresence                           Option = "up"
	OptionUserVerification                       Option = "uv"
	OptionUvToken                                Option = "uvToken"
	OptionPinUvAuthToken                         Option = "pinUvAuthToken"
	OptionNoMcGaPermissionsWithClientPin         Option = "noMcGaPermissionsWithClientPin"
	OptionLargeBlobs                             Option = "largeBlobs"
	OptionEnterpriseAttestation                  Option = "ep"
	OptionBioEnroll                              Option = "bioEnroll"
	OptionUserVerificationMgmtPreview            Option = "userVerificationMgmtPreview"
	OptionUvBioEnroll                            Option = "uvBioEnroll"
	OptionAuthenticatorConfig                    Option = "authnrCfg"
	OptionUvAcfg                                 Option = "uvAcfg"
	OptionCredentialManagement                   Option = "credMgmt"
	OptionPersistentCredentialManagementReadOnly Option = "perCredMgmtRO"
	OptionCredentialManagementPreview            Option = "credentialMgmtPreview"
	OptionSetMinPINLength                        Option = "setMinPINLength"
	OptionMakeCredentialUvNotRequired            Option = "makeCredUvNotRqd"
	OptionAlwaysUv                               Option = "alwaysUv"
)

type Permission byte

// CTAP 2.3 §6.5.5.7 pinUvAuthToken permissions:
// https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#gettingPinUvAuthToken
const (
	PermissionNone                                   Permission = 0x00
	PermissionMakeCredential                         Permission = 0x01
	PermissionGetAssertion                           Permission = 0x02
	PermissionCredentialManagement                   Permission = 0x04
	PermissionBioEnrollment                          Permission = 0x08
	PermissionLargeBlobWrite                         Permission = 0x10
	PermissionAuthenticatorConfiguration             Permission = 0x20
	PermissionPersistentCredentialManagementReadOnly Permission = 0x40
)
