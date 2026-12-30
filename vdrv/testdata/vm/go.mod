module vmtest

go 1.25.5

require github.com/randstev/vdrv v0.0.0

require golang.org/x/sys v0.45.0

require golang.org/x/crypto v0.52.0 // indirect

replace github.com/randstev/vdrv => ../../..
