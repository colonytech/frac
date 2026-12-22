# frac mark primitive

the frac mark is the order-1 three-dimensional hilbert generator closed into the seam of the cavity cube.

## construction

the mark's own description gives its construction.

- order-1 three-dimensional hilbert generator (the 3-bit reflected gray code) closed into the seam of the cavity cube, which divides its surface into two congruent three-face halves
- seen in schlegel perspective down the seam's rotary-reflection axis from √5 half-edges, so the far face is 1/φ² of the near
- one rim edge opened as the fixed boundary cut
- stroke 34, waist fillets 21 and 55, round rim joins, cut 55, width 377

## frame

- viewbox `0 0 512 512`, one `<path id="mark">` with `fill-rule="evenodd"`, fill `#000000` in `assets/mark.svg` and `#ffffff` in `assets/mark-dark.svg`
- ink box `377 x 329`, centred on `(256, 256)`
- 1 closed subpath in lowercase relative commands

## canon wrapper

- the path is written in lowercase relative commands with every coordinate kept to the digit, and renders before and after match pixel for pixel

## checks

- resvg renders the mark at 512, 64 and 32 px on `#ffffff` and `#000000`
- evenodd and nonzero renders match pixel for pixel
- the dark file differs from the light file in its fill value alone
