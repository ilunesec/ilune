package dexadmin

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Read before TestMain lowers hashCost.
var productionHashCost = hashCost

// Dex's cost would make these tests very slow with the race detector.
func TestMain(m *testing.M) {
	hashCost = bcrypt.MinCost
	os.Exit(m.Run())
}

// HashCost is the cost the package hashes with in these tests.
func HashCost() int {
	return hashCost
}

func TestPasswordsAreHashedAtDexsRecommendedCost(t *testing.T) {
	testCost := hashCost
	hashCost = productionHashCost
	t.Cleanup(func() { hashCost = testCost })
	_, hash, err := newPassword()
	if err != nil {
		t.Fatal(err)
	}
	if cost, err := bcrypt.Cost(hash); err != nil || cost != 12 {
		t.Errorf("hash cost = %d, %v; want 12, Dex's recommended cost", cost, err)
	}
}
