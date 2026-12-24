package blockchainbridge

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
)

// runtime-names.json holds the names of the runtime's pallets, calls and
// errors by index. The runtime's own test writes it and fails when it is out
// of date (blockchain/runtime/src/golden_fixtures.rs).
//
//go:embed runtime-names.json
var runtimeNamesJSON []byte

type palletNames struct {
	Name   string            `json:"name"`
	Calls  map[string]string `json:"calls"`
	Errors map[string]string `json:"errors"`
}

var runtimeNames = sync.OnceValue(func() map[string]palletNames {
	names := map[string]palletNames{}
	if err := json.Unmarshal(runtimeNamesJSON, &names); err != nil {
		panic(fmt.Sprintf("embedded runtime-names.json: %v", err))
	}
	return names
})

// RuntimeNamesSpec is the runtime spec_version the embedded names were
// generated for. A call index means a different call on another version.
const RuntimeNamesSpec = 42

// CallNameAt is "Pallet.call" for a call's two index bytes on a chain at spec
// version spec. On any other version it returns the bare indices and says why,
// so a call is never shown under a name that belongs to another runtime. An
// index this build does not know is shown as bare indices too.
func CallNameAt(spec uint32, index [2]byte) string {
	if spec != RuntimeNamesSpec {
		return fmt.Sprintf("pallet %d call %d (names are for spec %d, the chain runs spec %d)",
			index[0], index[1], RuntimeNamesSpec, spec)
	}
	pallet, known := runtimeNames()[strconv.Itoa(int(index[0]))]
	if call, ok := pallet.Calls[strconv.Itoa(int(index[1]))]; known && ok {
		return pallet.Name + "." + call
	}
	return fmt.Sprintf("pallet %d call %d", index[0], index[1])
}

// errorName is "Pallet.Error" for a module error, or the bare indices.
func errorName(pallet, code byte) string {
	names, known := runtimeNames()[strconv.Itoa(int(pallet))]
	if name, ok := names.Errors[strconv.Itoa(int(code))]; known && ok {
		return names.Name + "." + name
	}
	return fmt.Sprintf("pallet %d error %d", pallet, code)
}
