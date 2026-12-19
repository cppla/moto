package controller

import (
	"moto/config"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestAdmissionReleaseDuringReload(t *testing.T) {
	for _, scenario := range []string{"current", "removed"} {
		t.Run(scenario, func(t *testing.T) {
			const key = "127.0.0.1:18090"
			rule := reloadRule("release-during-reload", key, "127.0.0.1:9")
			rule.ProxyProtocol = &config.ProxyProtocolConfig{Accept: true, TrustedCIDRs: []string{"127.0.0.1/32"}}
			old, err := newRoutingGeneration(1, []*config.Rule{rule}, []string{key}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer old.retire()
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			admission := &listenerAdmission{perIP: make(map[netip.Addr]int)}
			state := &listenerState{
				key:       key,
				admission: admission,
				listener:  &pendingReloadAccept{pending: &reloadPipeConn{peer}},
			}
			s := &Server{
				admissionsByKey: map[string]*listenerAdmission{key: admission},
				listenersByKey:  map[string]*listenerState{key: state},
				retired:         make(map[uint64]*routingGeneration),
			}
			s.publishGeneration(old)
			// The handler holds its quota and lease while awaiting a PROXY header.
			if err := s.acceptLoop(t.Context(), state); err != nil {
				t.Fatal(err)
			}
			if admission.idle() {
				t.Fatal("pending handler did not reserve quota")
			}

			if scenario == "removed" {
				s.lifecycleMu.Lock()
				s.publishGeneration(&routingGeneration{id: 2})
				s.trackRetired(old)
				s.lifecycleMu.Unlock()
				old.retire()
			}

			// A reload commit may delay pruning, but draining a handler must
			// not require lifecycleMu, even after its listener was removed.
			s.lifecycleMu.Lock()
			_ = client.Close()
			drained := make(chan struct{})
			go func() {
				s.wg.Wait()
				close(drained)
			}()
			select {
			case <-drained:
			case <-time.After(2 * time.Second):
				t.Error("connection release blocked on lifecycleMu")
			}
			s.lifecycleMu.Unlock()
			<-drained
			s.retiredWatcherWG.Wait()
			if !admission.idle() {
				t.Fatal("quota still reserved after the handler drained")
			}
			got := s.admissionsByKey[key]
			if scenario == "removed" {
				if got != nil {
					t.Fatal("retired generation left an idle admission behind")
				}
			} else if got != admission {
				t.Fatal("lost the current listener's admission")
			}
		})
	}
}
