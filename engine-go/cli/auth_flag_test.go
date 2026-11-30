package cli

import (
	"os"
	"testing"
)

// --cookie / --header 任意位置生效，且必须从子命令参数里剥掉（否则 flag 解析报错）。
func TestExtractGlobalAuth(t *testing.T) {
	in := []string{"-u", "http://10.0.0.1", "--cookie", "JSESSIONID=x1", "paths"}
	rest, h := extractGlobalAuth(append(in[:0:0], in...))
	if h["Cookie"] != "JSESSIONID=x1" {
		t.Fatalf("Cookie 未取到: %v", h)
	}
	for _, a := range rest {
		if a == "--cookie" || a == "JSESSIONID=x1" {
			t.Fatalf("未剥离: %v", rest)
		}
	}
	if len(rest) != 3 || rest[0] != "-u" {
		t.Fatalf("剩余参数错: %v", rest)
	}
}

// --header 'K: V' 可重复；等号形态 --header=K:V 也要吃。
func TestExtractGlobalAuthMultiHeader(t *testing.T) {
	_, h := extractGlobalAuth([]string{
		"--header", "X-A: 1", "--header=X-B: 2", "all", "-t", "10.0.0.2",
	})
	if h["X-A"] != "1" || h["X-B"] != "2" {
		t.Fatalf("多值头解析错: %v", h)
	}
}

// 环境变量回退：bat 侧只 set 变量即可，命令行不用改。
func TestExtractGlobalAuthEnvFallback(t *testing.T) {
	t.Setenv("KARA_COOKIE", "SESSION=env1")
	t.Setenv("KARA_HEADER", "X-Trace: t1;;Authorization: Bearer e1")
	_, h := extractGlobalAuth([]string{"paths", "-u", "http://10.0.0.3"})
	if h["Cookie"] != "SESSION=env1" {
		t.Fatalf("env Cookie 未生效: %v", h)
	}
	if h["Authorization"] != "Bearer e1" {
		t.Fatalf("env 多头未生效: %v", h)
	}
	os.Unsetenv("KARA_COOKIE")
	os.Unsetenv("KARA_HEADER")
}

// 命令行优先于环境变量（人工覆盖自动化）。
func TestExtractGlobalAuthCLIWinsEnv(t *testing.T) {
	t.Setenv("KARA_COOKIE", "SESSION=env")
	_, h := extractGlobalAuth([]string{"--cookie", "SESSION=cli", "paths"})
	if h["Cookie"] != "SESSION=cli" {
		t.Fatalf("命令行未优先: %v", h)
	}
}

// 不带认证参数时不产生任何头（未认证扫描语义不变）。
func TestExtractGlobalAuthEmpty(t *testing.T) {
	os.Unsetenv("KARA_COOKIE")
	os.Unsetenv("KARA_HEADER")
	rest, h := extractGlobalAuth([]string{"cve", "-u", "http://10.0.0.4"})
	if len(h) != 0 {
		t.Fatalf("不该有头: %v", h)
	}
	if len(rest) != 3 {
		t.Fatalf("参数被吃掉: %v", rest)
	}
}
