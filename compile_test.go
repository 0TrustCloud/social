package main

import "testing"

func TestMainCompile(t *testing.T) {
	_ = App{}
	_ = BlobStore{}
	_ = Archiver{}
}