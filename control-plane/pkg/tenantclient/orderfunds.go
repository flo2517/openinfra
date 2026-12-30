package tenantclient

import (
	"context"
	"fmt"
)

// The chain withdraws the fee of an order at signing, as if it scanned the largest set of providers there can be, and
// gives back in the same block what the order did not use (ADR-046 Amendment 3). An order costs about 10 units on a
// small network, but its signer must hold these free. The runtime's tests compute them from the calls themselves
// (sdk/vectors/order-fees.json).
const orderFeeAtSigning uint64 = 211

// groupFeesAtSigning is the same for a group of 1 to 8 replicas.
var groupFeesAtSigning = [...]uint64{253, 301, 349, 398, 446, 495, 543, 590}

// existentialDeposit stays free on the account: a deposit can't be taken from it.
const existentialDeposit uint64 = 1

// RequiredOrderBalance is what a customer must hold free to sign an order with this many delivery locators.
func RequiredOrderBalance(locators int) uint64 {
	return orderFeeAtSigning + GroupDepositPerReplica(locators) + existentialDeposit
}

// RequiredGroupBalance is the same for a replica group. A size that the chain refuses costs nothing here.
func RequiredGroupBalance(replicas, locators int) uint64 {
	if replicas < 1 || replicas > len(groupFeesAtSigning) {
		return 0
	}
	return groupFeesAtSigning[replicas-1] + uint64(replicas)*GroupDepositPerReplica(locators) + existentialDeposit
}

// CheckOrderBalance refuses, before anything is signed, an order that the chain would refuse for lack of funds.
func CheckOrderBalance(free, need uint64) error {
	if free >= need {
		return nil
	}
	return fmt.Errorf("tenantclient: the free balance is %d units and this order needs %d at signing. That covers the "+
		"highest fee the chain can ask, most of which it gives back in the same block, and the deposit it holds until "+
		"the lease ends. Nothing was signed or paid; add funds, then submit again", free, need)
}

func (c *Client) checkOrderBalance(ctx context.Context, need uint64) error {
	free, err := c.FreeBalance(ctx)
	if err != nil {
		return fmt.Errorf("read the free balance: %w", err)
	}
	if err := CheckOrderBalance(free, need); err != nil {
		return err
	}
	// After a rotation the signing key pays the fees of the calls it signs, so it is checked as well.
	if c.signer != c.account {
		signing, err := c.SigningFreeBalance(ctx)
		if err != nil {
			return fmt.Errorf("read the signing key's free balance: %w", err)
		}
		if err := CheckOrderBalance(signing, need); err != nil {
			return fmt.Errorf("the signing key, which pays the fees after the rotation: %w", err)
		}
	}
	return nil
}
