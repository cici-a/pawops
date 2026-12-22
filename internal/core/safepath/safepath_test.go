package safepath

import "testing"

func TestProtectedRoots(t *testing.T) {
	bad := []string{
		"/", "/bin", "/etc", "/etc/ssh", "/etc/shadow", "/root", "/root/.ssh",
		"/home/app/.ssh", "/usr/bin/df", "/usr/lib/x", "/var/lib/docker",
		"/var/spool/cron", "/proc/self/root",
	}
	for _, p := range bad {
		if !IsProtectedRoot(p) {
			t.Errorf("%q 应当被视为受保护根", p)
		}
	}
	ok := []string{"/opt/app", "/opt/app/logs", "/opt/paw-demo/data", "/srv/data", "/data/web"}
	for _, p := range ok {
		if IsProtectedRoot(p) {
			t.Errorf("%q 不应被拦截", p)
		}
	}
}
