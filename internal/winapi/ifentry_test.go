//go:build windows

package winapi

import "testing"

func TestGetIfEntries(t *testing.T) {
	list, err := GetIfEntries()
	if err != nil {
		t.Fatalf("GetIfEntries: %v", err)
	}
	if len(list) == 0 {
		t.Fatal("no interfaces")
	}
	named := 0
	for _, e := range list {
		t.Logf("idx=%-3d type=%-2d oper=%d alias=%-28q desc=%-46q link=%.0fMbps inOct=%d inUcast=%d inNUcast=%d inDisc=%d inErr=%d outUcast=%d outNUcast=%d",
			e.Index, e.Type, e.OperStatus, e.Alias, e.Description, e.RecvLinkMbps, e.InOctets, e.InUcastPkts, e.InNUcastPkts, e.InDiscards, e.InErrors, e.OutUcastPkts, e.OutNUcast)
		if e.Alias != "" {
			named++
		}
	}
	if named == 0 {
		t.Fatal("no interface has an alias; MIB_IF_ROW2 offsets are likely wrong")
	}
}
