package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/internal/noresponse"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// The states of an address in ilune check.
const (
	connected    = "connected"
	notConnected = "not_connected"
	notTested    = "not_tested"
)

// connectivity is what ilune check found about the addresses that a scan of one source calls.
type connectivity struct {
	Addresses []address `json:"addresses"`
	Notes     []string  `json:"notes,omitempty"`
}

// address is one address and whether it answered.
type address struct {
	Address string `json:"address"`
	Status  string `json:"status"`
	// Reason is a coverage cause, such as dns, if Ilune can tell why it is not connected.
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Proxied means that a proxy opens the connection and looks up the name.
	Proxied bool `json:"proxied,omitempty"`
}

// probeBase replaces the transport of the connectivity requests. Tests set it.
var probeBase http.RoundTripper

// observation is how the check's own requests to one host ended. The zero value means that they
// showed nothing about it.
type observation struct {
	// status is that of an answer, or 0 if there was none.
	status int
	err    error
}

// target is an address to try, or one that is not tried and why.
type target struct {
	url      *url.URL
	client   *http.Client
	untested address
	// key tells two targets apart that could get different answers.
	key string
}

// prober tries the addresses of the selected sources while the sources are checked.
type prober struct {
	ctx     context.Context
	sources []scanconfig.Source
	// fixed holds, for each source, the addresses that are known before the check.
	fixed [][]address
	done  sync.WaitGroup

	mu     sync.Mutex
	probes map[string]func() address
}

// startConnectivity starts to try the addresses that the configuration gives: the server, and for
// each source the sign-in service and the hosts of its connector.
func startConnectivity(
	ctx context.Context, server *scanconfig.Server, sources []scanconfig.Source,
) *prober {
	p := &prober{
		ctx: ctx, sources: sources, fixed: make([][]address, len(sources)),
		probes: map[string]func() address{},
	}
	for i, source := range sources {
		targets := fixedTargets(server, source)
		p.done.Go(func() { p.fixed[i] = p.tryAll(targets) })
	}
	return p
}

// tryAll tries the targets a few at a time, and returns their results in the same order.
func (p *prober) tryAll(targets []target) []address {
	results := make([]address, len(targets))
	inTurn(p.ctx, len(targets), func(i int) { results[i] = p.try(targets[i]) }, func(int) {})
	return results
}

// try tries a target once, however many sources share it.
func (p *prober) try(t target) address {
	if t.url == nil {
		return t.untested
	}
	p.mu.Lock()
	once, ok := p.probes[t.key]
	if !ok {
		once = sync.OnceValue(func() address { return tryAddress(p.ctx, t.url, t.client) })
		p.probes[t.key] = once
	}
	p.mu.Unlock()
	return once()
}

// tryAddress sends one HEAD request with no credential. Any answer means that the address can be
// reached.
func tryAddress(ctx context.Context, location *url.URL, client *http.Client) address {
	through := proxied(location)
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, location.String(), nil)
	if err != nil {
		return untested(location.Host, "its address cannot be used in a request")
	}
	response, err := discovery.ReadOnly(client, nil, nil).Do(request)
	if err != nil {
		result, _ := failedAddress(location.Host, err, through)
		return result
	}
	_ = response.Body.Close()
	return answeredAddress(location.Host, response.StatusCode, through)
}

// proxied reports whether a connectivity request to location goes through a proxy.
func proxied(location *url.URL) bool {
	transport, ok := cmp.Or(probeBase, http.DefaultTransport).(*http.Transport)
	if !ok || transport.Proxy == nil {
		return false
	}
	proxy, err := transport.Proxy(&http.Request{URL: location})
	return err == nil && proxy != nil
}

func untested(host, why string) address {
	return address{Address: host, Status: notTested, Detail: why}
}

func answeredAddress(host string, status int, through bool) address {
	result := address{Address: host, Status: connected, Proxied: through}
	if status == http.StatusBadGateway || status == http.StatusGatewayTimeout {
		result.Detail = fmt.Sprintf("it answered HTTP %d, which a proxy on the way can send "+
			"when it cannot reach the address", status)
	}
	return result
}

// noConnection says what each cause of a request that got no answer means.
var noConnection = map[record.Cause]string{
	record.CauseDNS:               "DNS could not find the name",
	record.CauseConnectionRefused: "the connection was refused; check the firewall or proxy",
	record.CauseTLSUntrusted: "the certificate was not trusted; if a proxy inspects TLS, the " +
		"scanner must trust its certificate authority",
	record.CauseTimeout: "timed out; check the firewall or proxy",
}

// failedAddress is the result for a request that got no answer. It says only what the type of the
// error shows, because the text can quote a proxy or a server. conclusive is false if the error
// does not show that the address cannot be reached.
func failedAddress(host string, err error, through bool) (result address, conclusive bool) {
	result = address{Address: host, Status: notConnected, Proxied: through}
	reading := fetch.Assertion("connectivity/tenant", &noresponse.Error{Err: err}, 0)
	var op *net.OpError
	result.Detail, conclusive = noConnection[reading.Cause]
	switch {
	case errors.As(err, &op) && op.Op == "proxyconnect":
		result.Detail, conclusive = "the proxy could not be reached", true
	case errors.Is(err, context.DeadlineExceeded):
		result.Reason = string(record.CauseTimeout)
		result.Detail, conclusive = noConnection[record.CauseTimeout], true
	case conclusive:
		result.Reason = string(reading.Cause)
	case reading.Reason == fetch.ReasonUnreachable:
		result.Detail, conclusive = "there is no route to it; check the network", true
	case through:
		result.Detail = "the proxy did not open the connection, or the connection through it failed"
	default:
		result.Detail = "the request failed; check the network and proxy"
	}
	return result, conclusive
}

// fixedTargets returns the addresses of a source that are known before its check.
func fixedTargets(server *scanconfig.Server, source scanconfig.Source) []target {
	var targets []target
	if server != nil {
		targets = append(targets, serverTarget(server))
	}
	location, listed, why := source.SignInAddress()
	switch {
	case why != "":
		targets = append(targets, target{untested: untested("sign-in", why)})
	case location != nil:
		targets = append(targets, sourceTarget(source, location, listed))
	}
	for _, host := range connectorHosts(source) {
		// A token service can be on a host that the source is read from.
		if strings.HasPrefix(host, "*.") || location != nil &&
			strings.EqualFold(location.Hostname(), host) {
			continue
		}
		targets = append(targets, sourceTarget(source, settingAddress(source, host), true))
	}
	return targets
}

// settingAddress returns the address of a connector's host. Metadata.Hosts leaves out the port, so
// it is taken from the setting that names the host, if one does.
func settingAddress(source scanconfig.Source, host string) *url.URL {
	for _, value := range source.Settings {
		address, err := url.Parse(value)
		if err == nil && address.Scheme == "https" && strings.EqualFold(address.Hostname(), host) {
			return &url.URL{Scheme: "https", Host: address.Host, Path: "/"}
		}
	}
	return &url.URL{Scheme: "https", Host: host, Path: "/"}
}

// serverTarget tries the control plane as an upload reaches it, but without the token.
func serverTarget(server *scanconfig.Server) target {
	location, err := url.Parse(server.URL)
	if err != nil {
		return target{untested: untested("server.url", "it is not a URL")}
	}
	client := cli.NoRedirectClient()
	client.Timeout = defaultLimits.call
	if probeBase != nil {
		client.Transport = fetch.CheckLocations(probeBase)
	}
	return target{url: location, client: client, key: "server " + server.URL}
}

// sourceTarget tries an address as the source's requests reach it. listed means that the source's
// hosts setting must name it.
func sourceTarget(source scanconfig.Source, location *url.URL, listed bool) target {
	if listed && !source.AllowsHost(location.Hostname()) {
		return target{untested: untested(location.Host, "the source's hosts setting does not "+
			"list it, so a scan would not call it")}
	}
	return target{
		url: location, client: source.ProbeClient(probeBase, listed),
		key: source.CAFile + " " + location.String(),
	}
}

// connectorHosts returns the hosts that the source's connector reads from.
func connectorHosts(source scanconfig.Source) []string {
	build, ok := connectors[source.Integration]
	if !ok {
		return nil
	}
	if hosts := build().Metadata().Hosts; hosts != nil {
		return hosts(source.Settings)
	}
	return nil
}

// finish adds to each result the addresses of its source. results are in the order of the sources.
// A cancelled run stops the requests, so they prove nothing and are left out.
func (p *prober) finish(results []checkResult) {
	p.done.Wait()
	for i := range results {
		found := &connectivity{Addresses: p.fixed[i]}
		p.addFound(found, p.sources[i], results[i])
		results[i].Connectivity = found
	}
	if p.ctx.Err() != nil {
		for i := range results {
			results[i].Connectivity = nil
		}
		return
	}
	noteDNS(results)
}

// addFound adds the addresses that only the check learned of, such as key vaults. An address whose
// outcome the check's own requests show is not tried again.
func (p *prober) addFound(found *connectivity, source scanconfig.Source, result checkResult) {
	known := map[string]bool{}
	for _, a := range found.Addresses {
		known[a.Address] = true
	}
	var hosts []string
	for host := range result.seen {
		if !known[host] {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	rows := make([]address, len(hosts))
	var retry []target
	var places []int
	for i, host := range hosts {
		location := &url.URL{Scheme: "https", Host: host, Path: "/"}
		row, conclusive := observed(location, result.seen[host])
		if conclusive && source.AllowsHost(location.Hostname()) {
			rows[i] = row
			continue
		}
		retry = append(retry, sourceTarget(source, location, true))
		places = append(places, i)
	}
	for i, row := range p.tryAll(retry) {
		rows[places[i]] = row
	}
	found.Addresses = append(found.Addresses, rows...)
	addGaps(found, source, result, hosts)
}

// observed turns how the check's requests to a host ended into its result.
func observed(location *url.URL, seen observation) (address, bool) {
	switch {
	case seen.status != 0:
		return answeredAddress(location.Host, seen.status, proxied(location)), true
	case seen.err == nil:
		return address{}, false
	}
	return failedAddress(location.Host, seen.err, proxied(location))
}

// addGaps says which addresses could not be learned of, so that a short list is not taken to be
// the whole one.
func addGaps(
	found *connectivity, source scanconfig.Source, result checkResult, hosts []string,
) {
	unlisted := slices.ContainsFunc(result.Predictions, listsNothing)
	for _, pattern := range connectorHosts(source) {
		suffix, wildcard := strings.CutPrefix(pattern, "*")
		matches := func(host string) bool { return strings.HasSuffix(strings.ToLower(host), suffix) }
		switch {
		case !wildcard:
		case !slices.ContainsFunc(hosts, matches):
			found.Addresses = append(found.Addresses,
				untested(pattern, whyNoHosts(result, unlisted)))
		case unlisted:
			found.Notes = append(found.Notes, result.Source+": not every list that names the "+
				"addresses under "+pattern+" could be read, so some may be missing")
		}
	}
	if source.Integration != "entra" && source.Integration != "azure" {
		found.Notes = append(found.Notes, result.Source+": only the addresses that the "+
			"configuration names were tried; a scan of "+source.Integration+" may call others")
	}
}

// listsNothing reports that a list which names addresses could not be read.
func listsNothing(p prediction) bool {
	kind := record.Unit(p.Unit).Kind()
	return (kind == azure.UnitSubscriptions || kind == azure.UnitVaults) &&
		p.Access != sdk.AccessSufficient
}

func whyNoHosts(result checkResult, unlisted bool) string {
	switch {
	case result.signIn.result == signInFailed:
		return "the sign-in failed, so their names are not known"
	case result.Error != "":
		return "the check did not run far enough to learn their names"
	case unlisted:
		return "the lists that name them could not be read; see the results below"
	}
	return "the check found none"
}

// noteDNS says that DNS does not work if every name that was looked up from here was not found.
// One name alone can be a typing mistake.
func noteDNS(results []checkResult) {
	var rows []address
	for _, result := range results {
		rows = append(rows, result.Connectivity.Addresses...)
	}
	if !noNameFound(rows) {
		return
	}
	for _, result := range results {
		result.Connectivity.Notes = append(result.Connectivity.Notes,
			"DNS does not work on this machine: none of these names could be found")
	}
}

// noNameFound reports that at least two names were looked up from here, and none was found.
func noNameFound(rows []address) bool {
	names := map[string]bool{}
	for _, a := range rows {
		host, _, err := net.SplitHostPort(a.Address)
		if err != nil {
			host = a.Address
		}
		switch {
		case a.Status == notTested || a.Proxied || net.ParseIP(host) != nil:
		case a.Reason != string(record.CauseDNS):
			return false
		default:
			names[host] = true
		}
	}
	return len(names) > 1
}

// row is an address as it is printed, with the sources that found it so.
type row struct {
	address
	sources []string
}

// describeConnectivity lists every address once, for people. An address that sources found
// differently names its sources.
func describeConnectivity(results []checkResult) string {
	var rows []*row
	var notes []string
	seen := map[string]*row{}
	for _, result := range results {
		if result.Connectivity == nil {
			continue
		}
		for _, a := range result.Connectivity.Addresses {
			key := a.Address + " " + a.text()
			if seen[key] == nil {
				seen[key] = &row{address: a}
				rows = append(rows, seen[key])
			}
			seen[key].sources = append(seen[key].sources, result.Source)
		}
		for _, note := range result.Connectivity.Notes {
			if !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
		}
	}
	if len(rows) == 0 {
		return ""
	}
	return formatConnectivity(rows, notes)
}

func formatConnectivity(rows []*row, notes []string) string {
	times := map[string]int{}
	width := 0
	for _, r := range rows {
		times[r.Address]++
		width = max(width, len(cli.EscapeControl(r.Address)))
	}
	var b strings.Builder
	b.WriteString("Connectivity\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  %-*s  %s", width, cli.EscapeControl(r.Address), r.text())
		if times[r.Address] > 1 {
			fmt.Fprintf(&b, " (source %s)", strings.Join(r.sources, ", "))
		}
		b.WriteByte('\n')
	}
	if slices.ContainsFunc(rows, func(r *row) bool { return r.Proxied }) {
		notes = append(notes, "The proxy looks up the names of the addresses marked "+
			"\"through the proxy\", not this machine")
	}
	notes = append(notes, "Connected means only that the address answered. A key vault's "+
		"firewall or a missing permission can still stop the scanner; the results below show it")
	for _, note := range notes {
		fmt.Fprintf(&b, "  %s.\n", cli.EscapeControl(note))
	}
	return b.String() + "\n"
}

// text is an address's state as ilune check prints it.
func (a address) text() string {
	text := strings.ReplaceAll(a.Status, "_", " ")
	if a.Proxied {
		text += " (through the proxy)"
	}
	if a.Detail != "" {
		text += ": " + a.Detail
	}
	return text
}
