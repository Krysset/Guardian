package logout

import "testing"

// One address never gets more than logoutPerTarget deliveries at a time.
func TestLogoutDeliveriesPerAddressAreLimited(t *testing.T) {
	const uri = "https://slow.example/logout"
	for i := 0; i < logoutPerTarget; i++ {
		if !startDelivery(uri) {
			t.Fatalf("slot %d refused", i)
		}
	}
	if startDelivery(uri) {
		t.Error("a third delivery started")
	}
	if !startDelivery("https://other.example/logout") {
		t.Error("another address was held up")
	}
	endDelivery("https://other.example/logout")
	endDelivery(uri)
	if !startDelivery(uri) {
		t.Error("a freed slot was not reused")
	}
	endDelivery(uri)
	endDelivery(uri)
	if len(inFlight) != 0 {
		t.Errorf("slots left over: %v", inFlight)
	}
}
