# Screen formats

The screen is shown only in the firmware's 32-bit RGB and BGR modes: a mode given by bit masks (`PixelBitMask`) shows nothing, nor does one without a framebuffer (`PixelBltOnly`), which only a GPU driver could draw on after ExitBootServices.

- Class: Minor
- Why: Such a machine boots with the serial port alone; a test mode report still reaches the USB stick
- Stage: 2: the boot information carries the masks and the boot screen and `display` draw any pixel layout
