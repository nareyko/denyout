//go:build !linux

package hostguard

func handleCapsReplyForTest() (string, error) {
	return FormatCapsReply("denyout-cli", CapQUIC, CapTUN, CapVPN, CapFailPolicy, CapAudit, CapCAPin, CapProxyCap, CapSeparate, RevisionTag(HelperRevision)), nil
}
