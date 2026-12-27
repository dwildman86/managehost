// wfw is the WILDYE firewall edge.
//
//	wfw run   [-config /etc/wildye-firewall/config.json]   serve
//	wfw check [-config …]                                   check a config and exit
//	wfw version
//	wfw apply-update                                        install a staged update (root, from wildye-firewall-update.service)
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/control"
	"github.com/dwildman86/wildye-firewall/internal/edge"
	"github.com/dwildman86/wildye-firewall/internal/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := fs.String("config", "/etc/wildye-firewall/config.json", "config file")
	_ = fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "version":
		fmt.Println(edge.Version)
	case "check":
		cfg, err := config.Load(*path)
		if err != nil {
			fail(err)
		}
		fmt.Printf("ok: node %q, %d sites\n", cfg.Node, len(cfg.Sites))
	case "run":
		run(*path)
	case "apply-update":
		res, err := update.NewApplier().Apply()
		if err != nil {
			fail(err)
		}
		switch {
		case res == nil:
			fmt.Println("nothing to do")
		case res.OK:
			fmt.Printf("update %s: done (build %q, restart %v)\n", res.ID, res.Version, res.Reboot)
		default:
			fmt.Printf("update %s: %s\n", res.ID, res.Error)
		}
	default:
		usage()
	}
}

func run(path string) {
	cfg, err := config.Load(path)
	if err != nil {
		fail(err)
	}
	secret, err := edge.LoadSecret(cfg.SecretFile)
	if err != nil {
		fail(err)
	}
	srv, err := edge.New(cfg, secret, os.Stdout)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// SIGHUP: read the file again. A bad file is refused and the old config stays.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			next, err := config.Load(path)
			if err == nil {
				err = srv.Apply(next)
			}
			if err != nil {
				srv.Log.Printf("reload refused, keeping the running config: %v", err)
			} else {
				srv.Log.Printf("reloaded: %d sites", len(next.Sites))
			}
		}
	}()

	if cfg.Control.URL != "" {
		key, err := control.LoadKey(cfg.Control.KeyFile)
		if err != nil {
			fail(fmt.Errorf("control key: %w", err))
		}
		go control.New(srv, key, path).Run(ctx)
	}
	if err := srv.Run(ctx); err != nil {
		fail(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wfw run|check|version|apply-update [-config path]")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "wfw:", err)
	os.Exit(1)
}
