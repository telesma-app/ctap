// Command pqcheck reports, in plain language, which generation of signature
// algorithms the connected FIDO2 security keys support: only ES256/Ed25519,
// stronger classical curves (P-384, P-521), or post-quantum algorithms.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"os"
	"slices"
	"strings"

	"github.com/telesma-app/ctap/backend"
	directhid "github.com/telesma-app/ctap/backend/hid"
	"github.com/telesma-app/ctap/backend/hidproxy"
	ctappcsc "github.com/telesma-app/ctap/backend/pcsc"
	"github.com/telesma-app/ctap/client"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/options"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/ctap/transport"
	"github.com/telesma-app/ctap/transport/iso7816"
	token2transport "github.com/telesma-app/ctap/transport/token2"
	"github.com/telesma-app/pcsc"
)

const advisoryURL = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"

// Signature algorithms from the IANA COSE Algorithms registry (as updated on
// 2026-11-13) that the library does not define.
const (
	algorithmHSSLMS    cose.Algorithm = -46
	algorithmMLDSA44   cose.Algorithm = -48
	algorithmMLDSA65   cose.Algorithm = -49
	algorithmMLDSA87   cose.Algorithm = -50
	algorithmEd448     cose.Algorithm = -53
	algorithmWalnutDSA cose.Algorithm = -260
	algorithmESB256    cose.Algorithm = -265
	algorithmESB320    cose.Algorithm = -266
	algorithmESB384    cose.Algorithm = -267
	algorithmESB512    cose.Algorithm = -268
)

// state is the overall verdict for one key, ordered from worst to best.
type state int

const (
	stateBad       state = iota // only ES256/Ed25519
	stateTolerable              // at least P-384 or P-521
	stateGood                   // a post-quantum algorithm
)

type class int

const (
	classUnknown     class = iota // not known to this tool
	classWeak                     // P-256 ECDSA and Ed25519
	classOther                    // other classical algorithms that do not improve the verdict
	classStronger                 // ECDSA on P-384 and P-521
	classPostQuantum              // post-quantum algorithms
)

type algorithmInfo struct {
	name  string
	class class
}

var algorithms = map[cose.Algorithm]algorithmInfo{
	cose.AlgorithmES256:   {"ES256 (ECDSA P-256)", classWeak},
	cose.AlgorithmESP256:  {"ESP256 (ECDSA P-256)", classWeak},
	cose.AlgorithmEdDSA:   {"EdDSA (Ed25519)", classWeak},
	cose.AlgorithmEd25519: {"Ed25519", classWeak},

	cose.AlgorithmES384:  {"ES384 (ECDSA P-384)", classStronger},
	cose.AlgorithmESP384: {"ESP384 (ECDSA P-384)", classStronger},
	cose.AlgorithmES512:  {"ES512 (ECDSA P-521)", classStronger},
	cose.AlgorithmESP512: {"ESP512 (ECDSA P-521)", classStronger},

	cose.AlgorithmES256K: {"ES256K (ECDSA secp256k1)", classOther},
	algorithmEd448:       {"Ed448", classOther},
	algorithmESB256:      {"ESB256 (ECDSA brainpoolP256r1)", classOther},
	algorithmESB320:      {"ESB320 (ECDSA brainpoolP320r1)", classOther},
	algorithmESB384:      {"ESB384 (ECDSA brainpoolP384r1)", classOther},
	algorithmESB512:      {"ESB512 (ECDSA brainpoolP512r1)", classOther},
	algorithmWalnutDSA:   {"WalnutDSA", classOther},
	cose.AlgorithmRS256:  {"RS256 (RSA)", classOther},
	cose.AlgorithmRS384:  {"RS384 (RSA)", classOther},
	cose.AlgorithmRS512:  {"RS512 (RSA)", classOther},
	cose.AlgorithmRS1:    {"RS1 (RSA, SHA-1)", classOther},
	cose.AlgorithmPS256:  {"PS256 (RSA-PSS)", classOther},
	cose.AlgorithmPS384:  {"PS384 (RSA-PSS)", classOther},
	cose.AlgorithmPS512:  {"PS512 (RSA-PSS)", classOther},

	algorithmMLDSA44: {"ML-DSA-44", classPostQuantum},
	algorithmMLDSA65: {"ML-DSA-65", classPostQuantum},
	algorithmMLDSA87: {"ML-DSA-87", classPostQuantum},
	algorithmHSSLMS:  {"HSS-LMS", classPostQuantum},
}

// useColor enables ANSI colors; it is set when stdout is a terminal and
// NO_COLOR is unset.
var useColor bool

const (
	styleBold   = "1"
	styleDim    = "2"
	styleRed    = "1;31"
	styleGreen  = "1;32"
	styleYellow = "1;33"
	styleCyan   = "36"
	styleLink   = "4;36"
)

func paint(style, text string) string {
	if !useColor {
		return text
	}
	return "\x1b[" + style + "m" + text + "\x1b[0m"
}

type verdict struct {
	state  state
	style  string
	meter  string
	label  string
	reason string
	advice string
}

var (
	verdictGood = verdict{
		stateGood, styleGreen, "▰▰▰", "GOOD",
		"This key supports post-quantum protection.",
		"Turn it on wherever a website or service offers it.",
	}
	verdictTolerable = verdict{
		stateTolerable, styleYellow, "▰▰▱", "TOLERABLE",
		"No post-quantum protection, but stronger curves than ES256/Ed25519.",
		"Prefer P-384 / P-521 where you can, and plan a move to a key with ML-DSA.",
	}
	verdictBad = verdict{
		stateBad, styleRed, "▰▱▱", "BAD",
		"This key offers nothing stronger than ES256/Ed25519.",
		"Replace it with a key that supports ML-DSA.",
	}
	verdictSilent = verdict{
		stateBad, styleRed, "▰▱▱", "BAD",
		"This key did not report its algorithms. Older models do this and support ES256 only.",
		"Replace it with a key that supports ML-DSA.",
	}
)

// usbKey is a FIDO HID transport together with its USB product name.
type usbKey struct {
	transport.Device

	product string
}

// enumerateUSB opens FIDO HID keys, keeping the USB product name of each.
func enumerateUSB(ctx context.Context) iter.Seq2[transport.Device, error] {
	return func(yield func(transport.Device, error) bool) {
		for info, err := range directhid.Devices(ctx) {
			if err != nil {
				if !yield(nil, err) {
					return
				}
				continue
			}

			device, err := directhid.Open(ctx, info.Path)
			if err != nil {
				if !yield(nil, err) {
					return
				}
				continue
			}

			key := usbKey{Device: device}
			if product := info.ProductStr.Value; product != nil {
				key.product = *product
			}
			if !yield(key, nil) {
				return
			}
		}
	}
}

// enumerateSmartCards opens inserted PC/SC cards as FIDO transports, trying
// the standard FIDO applet first and Token2's proprietary one second, so each
// card is reported once. Readers that are the smart card interface of a key
// already examined over USB are skipped.
func enumerateSmartCards(usbNames *[]string) backend.Enumerator {
	return func(ctx context.Context) iter.Seq2[transport.Device, error] {
		return func(yield func(transport.Device, error) bool) {
			for reader, err := range ctappcsc.Devices(ctx) {
				if err != nil {
					yield(nil, err)
					return
				}
				if isUSBKeyReader(reader.Name, *usbNames) {
					continue
				}
				if !yield(openCard(ctx, reader.Name)) {
					return
				}
			}
		}
	}
}

// isUSBKeyReader reports whether a PC/SC reader name, which pcscd builds from
// the USB manufacturer and product strings, belongs to one of the USB keys.
func isUSBKeyReader(reader string, usbNames []string) bool {
	return slices.ContainsFunc(usbNames, func(name string) bool {
		return strings.Contains(reader, name)
	})
}

// openCard opens one card. The library insists on exclusive access, which
// fails whenever another program (a browser, for example) keeps the card
// open. Reading getInfo does not need exclusivity, so a busy card is opened
// in shared mode and left unreset.
func openCard(ctx context.Context, reader string) (transport.Device, error) {
	options := []pcsc.OpenOption{
		pcsc.WithShareMode(pcsc.ShareModeExclusive),
		pcsc.WithDisconnectDisposition(pcsc.DispositionResetCard),
	}

	card, err := pcsc.Open(reader, options...)
	if errors.Is(err, pcsc.ErrSharingViolation) {
		options = []pcsc.OpenOption{pcsc.WithShareMode(pcsc.ShareModeShared)}
		card, err = pcsc.Open(reader, options...)
	}
	if err != nil {
		return nil, err
	}

	standard, standardErr := iso7816.Open(ctx, card)
	if standardErr == nil {
		return standard, nil
	}
	if err := card.Close(); err != nil {
		return nil, errors.Join(standardErr, err)
	}

	// The failed applet selection may have invalidated the connection.
	card, err = pcsc.Open(reader, options...)
	if err != nil {
		return nil, errors.Join(standardErr, err)
	}
	proprietary, err := token2transport.New(ctx, card)
	if err != nil {
		// Not a Token2 card either: the standard failure is the one to show.
		return nil, errors.Join(standardErr, card.Close())
	}

	return proprietary, nil
}

// Exit codes: 0 - every key is post-quantum ready, 1 - the worst key is
// tolerable, 2 - at least one key is bad, 3 - no keys found.
func main() {
	if stat, err := os.Stdout.Stat(); err == nil && stat.Mode()&os.ModeCharDevice != 0 {
		useColor = os.Getenv("NO_COLOR") == ""
	}

	probing := flag.Bool("probe", false,
		"also look for algorithms the key supports but does not advertise, by asking it\n"+
			"to start creating a credential with each one; the key may blink, do not touch it")
	flag.Parse()

	fmt.Println()
	found, worst := run(context.Background(), os.Stdout, *probing)

	fmt.Println(paint(styleBold, "📖 Why this matters"))
	fmt.Println("   NSA advisory on moving to post-quantum cryptography:")
	fmt.Println("   " + paint(styleLink, advisoryURL))
	fmt.Println()

	if found == 0 {
		os.Exit(3)
	}
	os.Exit(int(stateGood - worst))
}

// run reports every reachable key and returns how many were examined and the
// worst verdict among them.
func run(ctx context.Context, out io.Writer, probing bool) (found int, worst state) {
	worst = stateGood
	var usbNames []string
	sources := []struct {
		name      string
		enumerate backend.Enumerator
	}{
		{"USB", enumerateUSB},
		{"USB, Windows proxy", hidproxy.Enumerate},
		{"Smart card / NFC", enumerateSmartCards(&usbNames)},
	}
	var problems []string
	skip := func(sourceName string, err error) {
		if errors.Is(err, hidproxy.ErrNotSupported) {
			return
		}
		// A card without the standard FIDO applet is not a security key on
		// this path: a bank card, or a key the Token2 source handles instead.
		if strings.Contains(err.Error(), "select FIDO applet") {
			return
		}
		problem := fmt.Sprintf("%s: %v", sourceName, err)
		if errors.Is(err, pcsc.ErrSharingViolation) {
			problem = sourceName + ": the card reader is locked by another program"
		}
		if !slices.Contains(problems, problem) {
			problems = append(problems, problem)
		}
	}

	for _, source := range sources {
		for deviceTransport, err := range source.enumerate(ctx) {
			if err != nil {
				skip(source.name, err)
				continue
			}

			info, probed, err := examine(ctx, deviceTransport, probing)
			if err != nil {
				skip(source.name, err)
				continue
			}

			// Only a key that was actually examined over USB may hide its
			// smart card interface: if USB failed, that interface is the
			// way left to reach the key.
			if key, ok := deviceTransport.(usbKey); ok && key.product != "" {
				usbNames = append(usbNames, key.product)
			}

			found++
			worst = min(worst, report(out, fmt.Sprintf("Key #%d · %s", found, source.name), info, probed))
		}
	}

	if len(problems) > 0 {
		fmt.Fprintln(out, paint(styleYellow, "⚠️  Some keys may be missing from this report"))
		locked := false
		for _, problem := range problems {
			fmt.Fprintln(out, "   • "+problem)
			locked = locked || strings.Contains(problem, "locked by another program")
		}
		if locked {
			fmt.Fprintln(out, "   "+paint(styleCyan, "➜")+" Close apps that use smart cards and run the check again.")
		}
		fmt.Fprintln(out)
	}

	if found == 0 {
		fmt.Fprintln(out, "🔌 No security keys found. Plug in your key and run the check again.")
		fmt.Fprintln(out)
	}

	return found, worst
}

// examine reads what the key advertises and, when asked, probes it for more.
// It closes the transport.
func examine(
	ctx context.Context,
	device transport.Device,
	probing bool,
) (protocol.AuthenticatorGetInfoResponse, *probeResult, error) {
	ctap, err := client.NewClient(options.WithTransport(device))
	if err != nil {
		return protocol.AuthenticatorGetInfoResponse{}, nil, errors.Join(err, device.Close())
	}

	info, err := ctap.GetInfo(ctx)
	if err != nil {
		return info, nil, errors.Join(err, device.Close())
	}

	var probed *probeResult
	if probing {
		probed = new(probe(ctx, ctap, info))
	}

	return info, probed, device.Close()
}

// report prints the verdict for one key and returns it. Algorithms found only
// by probing count towards the verdict and are marked as hidden.
func report(out io.Writer, title string, info protocol.AuthenticatorGetInfoResponse, probed *probeResult) state {
	byClass := map[class][]string{}
	if probed != nil {
		for _, algorithm := range probed.hidden {
			known := algorithms[algorithm]
			byClass[known.class] = append(byClass[known.class], known.name+" (hidden)")
		}
	}
	for _, parameters := range info.Algorithms {
		known, found := algorithms[parameters.Algorithm]
		if !found {
			known = algorithmInfo{fmt.Sprintf("COSE %d", parameters.Algorithm), classUnknown}
		}
		byClass[known.class] = append(byClass[known.class], known.name)
	}

	result := verdictBad
	switch {
	case len(byClass[classPostQuantum]) > 0:
		result = verdictGood
	case len(byClass[classStronger]) > 0:
		result = verdictTolerable
	case len(info.Algorithms) == 0 && len(byClass) == 0:
		result = verdictSilent
	}

	rail := paint(styleDim, "│")
	line := func(format string, args ...any) {
		fmt.Fprintln(out, strings.TrimRight(rail+"  "+fmt.Sprintf(format, args...), " "))
	}

	fmt.Fprintln(out, paint(styleDim, "╭─")+" 🔑 "+paint(styleBold, title))
	line("%s", paint(styleDim, "model "+info.AAGUID.String()))
	line("")
	line("%s", paint(result.style, result.meter+"  "+result.label))
	line("%s", result.reason)
	line("%s %s", paint(styleCyan, "➜"), result.advice)
	line("")
	line("%s", tier("Post-quantum", byClass[classPostQuantum], styleGreen))
	line("%s", tier("P-384 / P-521", byClass[classStronger], styleYellow))
	line("%s", tier("ES256 / Ed25519", byClass[classWeak], styleRed))
	if names := byClass[classOther]; len(names) > 0 {
		line("%s", tier("Other classical", names, styleDim))
	}
	if names := byClass[classUnknown]; len(names) > 0 {
		line("%s", tier("Not recognized", names, styleDim))
	}
	if probed != nil {
		line("")
		line("%s", probeSummary(*probed))
	}
	fmt.Fprintln(out, paint(styleDim, "╰─"))
	fmt.Fprintln(out)

	return result.state
}

// probeSummary renders the outcome of probing for unadvertised algorithms.
func probeSummary(probed probeResult) string {
	if probed.inconclusive {
		return paint(styleDim, "🔍 Probe: inconclusive, this key does not answer in a way that can be probed.")
	}

	summary := paint(styleDim, "🔍 Probe: nothing beyond what the key advertises.")
	if len(probed.hidden) > 0 {
		summary = fmt.Sprintf("🔍 Probe: %d hidden algorithm(s) found.", len(probed.hidden))
	}
	if len(probed.unclear) == 0 {
		return summary
	}

	names := make([]string, 0, len(probed.unclear))
	for _, algorithm := range probed.unclear {
		names = append(names, algorithms[algorithm].name)
	}

	// The second line is indented to sit under the first inside the card.
	return summary + "\n" + paint(styleDim, "│") + "     No clear answer for " + strings.Join(names, ", ") +
		": the key was busy or waiting for a touch."
}

// tier renders one row of the algorithm checklist.
func tier(label string, names []string, style string) string {
	if len(names) == 0 {
		return paint(styleDim, fmt.Sprintf("○ %-16s —", label))
	}
	return fmt.Sprintf("%s %-16s %s", paint(style, "●"), label, strings.Join(names, " · "))
}
