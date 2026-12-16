//! Property-based tests: lossless round trips and panic-freedom on arbitrary input.

use proptest::prelude::*;
use rukibootmgr::devpath::{DevicePath, DevicePathNode, HardDriveNode};
use rukibootmgr::guid::Guid;
use rukibootmgr::loadopt::{BootOrder, LoadOption, LoadOptionAttributes};

fn ucs2_text() -> impl Strategy<Value = String> {
    // BMP characters excluding NUL and surrogates.
    proptest::collection::vec(prop_oneof![1u32..0xD800, 0xE000u32..0x1_0000], 0..24)
        .prop_map(|v| v.into_iter().filter_map(char::from_u32).collect())
}

fn node() -> impl Strategy<Value = DevicePathNode> {
    prop_oneof![
        (any::<u8>(), any::<u8>())
            .prop_map(|(function, device)| DevicePathNode::Pci { function, device }),
        (any::<u32>(), any::<u32>()).prop_map(|(hid, uid)| DevicePathNode::Acpi { hid, uid }),
        (any::<u16>(), any::<u16>(), any::<u16>()).prop_map(
            |(hba_port, port_multiplier_port, lun)| DevicePathNode::Sata {
                hba_port,
                port_multiplier_port,
                lun
            }
        ),
        (any::<u32>(), any::<[u8; 8]>()).prop_map(|(namespace_id, eui64)| DevicePathNode::Nvme {
            namespace_id,
            eui64
        }),
        "[a-z:/.]{0,40}".prop_map(DevicePathNode::Uri),
        (
            any::<u32>(),
            any::<u64>(),
            any::<u64>(),
            any::<[u8; 16]>(),
            any::<u8>(),
            any::<u8>()
        )
            .prop_map(
                |(
                    partition_number,
                    partition_start,
                    partition_size,
                    signature,
                    mbr_type,
                    signature_type,
                )| {
                    DevicePathNode::HardDrive(HardDriveNode {
                        partition_number,
                        partition_start,
                        partition_size,
                        signature,
                        mbr_type,
                        signature_type,
                    })
                }
            ),
        ucs2_text().prop_map(DevicePathNode::FilePath),
        any::<[u8; 16]>().prop_map(|b| DevicePathNode::FirmwareFile(Guid::from_bytes(b))),
        any::<[u8; 16]>().prop_map(|b| DevicePathNode::FirmwareVolume(Guid::from_bytes(b))),
        Just(DevicePathNode::EndInstance),
        // BBS (type 5) is never decoded into a typed variant, so it round-trips structurally.
        (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..32)).prop_map(
            |(sub_type, data)| DevicePathNode::Unknown {
                node_type: 5,
                sub_type,
                data
            }
        ),
    ]
}

fn load_option() -> impl Strategy<Value = LoadOption> {
    (
        any::<u32>(),
        ucs2_text(),
        proptest::collection::vec(node(), 0..6),
        proptest::collection::vec(any::<u8>(), 0..4),
        proptest::collection::vec(any::<u8>(), 0..8),
        proptest::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(
            |(attrs, description, nodes, end_data, trailing, optional_data)| LoadOption {
                attributes: LoadOptionAttributes(attrs),
                description,
                device_path: DevicePath {
                    nodes,
                    end_data,
                    trailing,
                },
                optional_data,
            },
        )
}

proptest! {
    #[test]
    fn load_option_structure_round_trips(lo in load_option()) {
        let bytes = lo.encode().unwrap();
        prop_assert_eq!(LoadOption::decode(&bytes).unwrap(), lo);
    }

    #[test]
    fn decode_never_panics_and_is_lossless_when_it_succeeds(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(lo) = LoadOption::decode(&bytes) {
            prop_assert_eq!(lo.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn device_path_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        if let Ok(dp) = DevicePath::decode(&bytes) {
            prop_assert_eq!(dp.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn boot_order_round_trips(v in proptest::collection::vec(any::<u16>(), 0..64)) {
        let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
        prop_assert_eq!(BootOrder::decode(&bytes).unwrap().encode(), bytes);
    }
}
