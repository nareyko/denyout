package hostguard

// helperPeerAuthorized is deny-by-default: the helper needs a configured owner
// (>0) and a peer credential that is that owner or root. Unknown peers (-1)
// and a missing owner are refused.
func helperPeerAuthorized(ownerUID, peerUID int) bool {
	if ownerUID <= 0 || peerUID < 0 {
		return false
	}
	return peerUID == ownerUID || peerUID == 0
}
