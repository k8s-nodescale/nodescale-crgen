package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/k8s-nodescale/nodescale-crgen/internal/crgen"
)

type optionalInt struct {
	set   bool
	value int
}

func (o *optionalInt) String() string {
	if !o.set {
		return ""
	}
	return strconv.Itoa(o.value)
}

func (o *optionalInt) Set(s string) error {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("invalid integer %q", s)
	}
	o.value = v
	o.set = true
	return nil
}

func main() {
	var (
		provider      string
		template      string
		hostRoot      string
		replicas      optionalInt
		vmIPOffset    optionalInt
		corpPrefix    string
		corpNamespace string
	)
	fs := flag.NewFlagSet("nodescale-crgen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&provider, "provider", "", "platform provider: vcd or vsphere (required)")
	fs.StringVar(&template, "template", "", "VM template name written to spec.flavor.template (required)")
	fs.StringVar(&hostRoot, "host-root", "/host", "root of the host filesystem inside the debug pod")
	fs.Var(&replicas, "replicas", "override spec.replicas (default: worker ordinal from /etc/hostname)")
	fs.Var(&vmIPOffset, "vm-ip-offset", "override computed spec.ipPlan.vmIPOffset")
	fs.StringVar(&corpPrefix, "corp", "", "corporate manifest prefix: emit CA ConfigMap and SSSD Secret and reference them in the profile (e.g. cluster name)")
	fs.StringVar(&corpNamespace, "corp-namespace", "nodescale-system", "namespace for generated CA ConfigMap and SSSD Secret")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s --provider vcd|vsphere --template <name> [flags]\n\nPrints K8sWorkerProfile + K8sWorkerPool YAML to stdout; warnings are YAML comments at the end.\n\n", os.Args[0])
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional arguments: %v\n", fs.Args())
		os.Exit(2)
	}
	opts := crgen.Options{
		Provider:      provider,
		Template:      template,
		HostRoot:      hostRoot,
		CorpPrefix:    corpPrefix,
		CorpNamespace: corpNamespace,
	}
	if replicas.set {
		if replicas.value < 0 || replicas.value > int(^uint32(0)>>1) {
			fmt.Fprintf(os.Stderr, "nodescale-crgen: --replicas out of range: %d\n", replicas.value)
			os.Exit(2)
		}
		v := int32(replicas.value)
		opts.Replicas = &v
	}
	if vmIPOffset.set {
		v := vmIPOffset.value
		opts.VMIPOffset = &v
	}
	manifest, err := crgen.Generate(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nodescale-crgen: %v\n", err)
		os.Exit(1)
	}
	yamlBytes, err := manifest.RenderYAML()
	if err != nil {
		fmt.Fprintf(os.Stderr, "nodescale-crgen: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(yamlBytes); err != nil {
		fmt.Fprintf(os.Stderr, "nodescale-crgen: write stdout: %v\n", err)
		os.Exit(1)
	}
}
