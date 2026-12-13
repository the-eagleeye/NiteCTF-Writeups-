# Q8 (volshell) - DEVICE_OBJECT of BiosToolCommonDriver and its SecurityDescriptor pointer.
# driver object address comes from:  vol -f $M windows.driverscan | grep -i biostool
# run: volshell -f $M -w --script writeup/scripts/q8_devobj.py --script-only
DRIVER_OBJECT = 0x9387c9826e20

kernel = self.config["kernel"]
k = self.context.modules[kernel]
nt = k.symbol_table_name
drv = self.context.object(nt + "!_DRIVER_OBJECT", layer_name=k.layer_name, offset=DRIVER_OBJECT)
print("Driver:", drv.DriverName.get_string(), " DriverStart:", hex(drv.DriverStart))

dev = drv.DeviceObject                       # first device in the driver's device list
while dev and int(dev):
    d = dev.dereference()
    print(f"DEVICE_OBJECT      {int(dev) & 0xffffffffffff:#x}")
    print(f"  DeviceType       {int(d.DeviceType):#x}   Characteristics {int(d.Characteristics):#x}")
    print(f"  SecurityDescriptor {int(d.SecurityDescriptor):#x}  (48-bit: {int(d.SecurityDescriptor) & 0xffffffffffff:#x})")
    dev = d.NextDevice
