package aws

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	settings
	endpoint func(region string) string
	client   *fetch.Client
}

// epoch is an AWS timestamp in seconds since 1970, with up to three decimals.
// Ilune rounds it to the millisecond, because a float cannot hold the decimals
// exactly.
type epoch float64

func (e *epoch) time() *time.Time {
	if e == nil || *e == 0 {
		return nil
	}
	t := time.UnixMilli(int64(math.Round(float64(*e) * 1000))).UTC()
	return &t
}

// secret holds what Ilune reads from ListSecrets, which never returns a secret
// value. Ilune does not read the description or tags, which are free text.
type secret struct {
	ARN             string `json:"ARN"`
	Name            string `json:"Name"`
	Created         *epoch `json:"CreatedDate"`
	Changed         *epoch `json:"LastChangedDate"`
	Accessed        *epoch `json:"LastAccessedDate"`
	Rotated         *epoch `json:"LastRotatedDate"`
	NextRotation    *epoch `json:"NextRotationDate"`
	Deleted         *epoch `json:"DeletedDate"`
	RotationEnabled bool   `json:"RotationEnabled"`
	OwningService   string `json:"OwningService"`
	PrimaryRegion   string `json:"PrimaryRegion"`
}

type listPage struct {
	SecretList []secret `json:"SecretList"`
	NextToken  string   `json:"NextToken"`
}

func (s *scan) page(region, token string, size int) (listPage, error) {
	request := map[string]any{"MaxResults": size, "IncludePlannedDeletion": true}
	if token != "" {
		request["NextToken"] = token
	}
	body, err := json.Marshal(request)
	if err != nil {
		return listPage{}, fmt.Errorf("encode ListSecrets: %w", err)
	}
	header := http.Header{
		"X-Amz-Target": {listSecrets}, "Content-Type": {"application/x-amz-json-1.1"},
	}
	var answer listPage
	_, err = s.client.Post(s.Ctx, s.endpoint(region), header, body, &answer)
	return answer, err
}

// eachSecret lists the secrets of every region. If one region fails, it still
// reads the others, and then returns the first error.
func (s *scan) eachSecret(each func(region string, item secret) error) error {
	var first error
	for _, region := range s.regions {
		err := s.listRegion(region, each)
		if s.Fatal(err) {
			return err
		}
		if err == nil {
			s.Progress()
		} else if first == nil {
			first = err
		}
	}
	return first
}

// listRegion lists one region's secrets. If AWS repeats a page token, it
// returns an error instead of reading the same pages again.
func (s *scan) listRegion(region string, each func(string, secret) error) error {
	token := ""
	guard := fetch.NewPages("ListSecrets in "+region, "")
	for {
		page, err := s.page(region, token, 100)
		if err != nil {
			return err
		}
		for _, item := range page.SecretList {
			if err := s.checkAccount(item.ARN); err != nil {
				return err
			}
			if err := each(region, item); err != nil {
				return err
			}
		}
		if err := guard.Next(page.NextToken); err != nil {
			return err
		}
		if page.NextToken == "" {
			return nil
		}
		token = page.NextToken
	}
}

// checkAccount refuses a secret from another account, because the credentials
// then belong to the wrong account.
func (s *scan) checkAccount(arn string) error {
	parts := strings.Split(arn, ":")
	if len(parts) < 6 || parts[4] != s.account {
		return fmt.Errorf("ListSecrets returned a secret outside account %s; "+
			"the credentials are for another account", s.account)
	}
	return nil
}

func (s *scan) secrets() error {
	return s.eachSecret(func(region string, item secret) error {
		state := record.CredentialActive
		if item.Deleted != nil {
			state = record.CredentialInactive
		}
		attributes := map[string]any{
			"region": region, "rotation_enabled": item.RotationEnabled,
		}
		addTime(attributes, "last_rotated", item.Rotated)
		addTime(attributes, "next_rotation", item.NextRotation)
		addText(attributes, "owning_service", item.OwningService)
		addText(attributes, "primary_region", item.PrimaryRegion)
		return s.Track(s.Emit.SecretEntry(record.SecretEntry{
			Key: "aws-secret:" + item.ARN, Unit: instance(UnitSecrets), Kind: kindSecret,
			Class: record.ClassSecret,
			Store: record.Ref{
				Key:     "aws-secretsmanager:" + s.account + "/" + region,
				RefKind: record.RefResource, DisplayName: "Secrets Manager " + region,
			},
			DisplayName: item.Name, CreatedAt: item.Created.time(), UpdatedAt: item.Changed.time(),
			Expiry: record.ExpiryNone, State: state, Attributes: attributes,
		}))
	})
}

// access records the day each secret was last read. AWS keeps only the date,
// and has nothing for a secret that was never read.
func (s *scan) access() error {
	return s.eachSecret(func(_ string, item secret) error {
		return s.Track(s.Emit.Usage(record.Usage{
			Key: "aws-secret:" + item.ARN, Unit: instance(UnitSecretAccess),
			LastUsedAt: item.Accessed.time(), Basis: "secret_read", Window: "secret_lifetime",
		}))
	})
}

func addTime(attributes map[string]any, name string, value *epoch) {
	if t := value.time(); t != nil {
		attributes[name] = t.Format(time.RFC3339)
	}
}

func addText(attributes map[string]any, name, value string) {
	if value != "" {
		attributes[name] = value
	}
}
