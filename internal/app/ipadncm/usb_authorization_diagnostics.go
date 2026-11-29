package ipadncm

type usbAuthorizationReadback struct {
	USB                   USBDescriptorRecheckDiagnostic `json:"usb"`
	ExactRootPresent      bool                           `json:"exact_root_present_not_authorization"`
	NetworkLayoutEligible bool                           `json:"network_layout_eligible_not_authorization"`
	CurrentConfiguration  byte                           `json:"current_configuration"`
	RejectionCodesOmitted int                            `json:"rejection_codes_omitted"`
	ReadCodesOmitted      int                            `json:"connection_read_codes_omitted"`
}
