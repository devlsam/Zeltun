use std::collections::HashSet;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const SUBLAYER: GUID = GUID::from_u128(0x01a24c4a_c861_785d_a249_5f66d2606430);
const REDIRECT_V4: GUID = GUID::from_u128(0x01a24c4a_c85e_74cc_8f87_c657f27e9e1f);
const REDIRECT_V6: GUID = GUID::from_u128(0x01a24c4a_c861_71b0_bd3b_4f094cb1efba);

pub(super) struct Policy(HANDLE);

// Each session is owned by one engine and accessed only during start and stop.
unsafe impl Send for Policy {}

impl Drop for Policy {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Policy {
    pub(super) fn install(apps: &[&Path], ports: [u16; 2]) -> Result<Self, String> {
        let label: Vec<u16> = "Zeltun WFP TCP".encode_utf16().chain([0]).collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: label.as_ptr().cast_mut(),
            description: null_mut(),
        };
        let session = FWPM_SESSION0 {
            displayData: display,
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 2_000,
            ..unsafe { std::mem::zeroed() }
        };
        let mut handle = null_mut();
        check("open WFP session", unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        let policy = Self(handle);
        let configuration = [
            (
                REDIRECT_V4,
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                ports[0],
            ),
            (
                REDIRECT_V6,
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                ports[1],
            ),
        ];

        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: display,
            weight: 0x100,
            ..unsafe { std::mem::zeroed() }
        };
        check("add Zeltun WFP sublayer", unsafe {
            FwpmSubLayerAdd0(handle, &sublayer, null_mut())
        })?;
        for (key, redirect_layer, _, _) in configuration {
            let callout = FWPM_CALLOUT0 {
                calloutKey: key,
                applicableLayer: redirect_layer,
                displayData: display,
                ..unsafe { std::mem::zeroed() }
            };
            check("add WFP callout", unsafe {
                FwpmCalloutAdd0(handle, &callout, null_mut(), null_mut())
            })?;
            policy.check_driver(key)?;
        }

        let host_id = AppId::lookup(&std::env::current_exe().map_err(|error| error.to_string())?)?;
        let mut app_ids = Vec::new();
        let mut seen = HashSet::new();
        for path in apps {
            let app_id = AppId::lookup(path)?;
            if app_id.bytes() == host_id.bytes() {
                return Err("The Zeltun host must remain outside the WFP proxy list".into());
            }
            if seen.insert(app_id.bytes().to_vec()) {
                app_ids.push(app_id);
            }
        }

        check("begin WFP transaction", unsafe {
            FwpmTransactionBegin0(handle, 0)
        })?;
        let result = (|| {
            for app_id in &app_ids {
                for (key, redirect_layer, auth_layer, port) in configuration {
                    let mut conditions = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_ALE_APP_ID,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_BLOB_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_FLAGS,
                            matchType: FWP_MATCH_FLAGS_NONE_SET,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                                },
                            },
                        },
                        protocol(6),
                    ];
                    let redirect = FWPM_FILTER0 {
                        displayData: display,
                        layerKey: redirect_layer,
                        subLayerKey: SUBLAYER,
                        numFilterConditions: conditions.len() as u32,
                        filterCondition: conditions.as_mut_ptr(),
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_CALLOUT_TERMINATING,
                            Anonymous: FWPM_ACTION0_0 { calloutKey: key },
                        },
                        Anonymous: FWPM_FILTER0_0 {
                            rawContext: (u64::from(std::process::id()) << 32) | u64::from(port),
                        },
                        ..unsafe { std::mem::zeroed() }
                    };
                    check("add TCP redirect filter", unsafe {
                        FwpmFilterAdd0(handle, &redirect, null_mut(), null_mut())
                    })?;

                    // This stage only transports TCP. Prevent selected apps from
                    // bypassing that policy over QUIC or other outbound UDP.
                    let mut udp_conditions = [conditions[0], conditions[1], protocol(17)];
                    let block_udp = FWPM_FILTER0 {
                        layerKey: auth_layer,
                        filterCondition: udp_conditions.as_mut_ptr(),
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            Anonymous: FWPM_ACTION0_0 {
                                filterType: GUID::from_u128(0),
                            },
                        },
                        Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
                        ..redirect
                    };
                    check("add selected-app UDP block", unsafe {
                        FwpmFilterAdd0(handle, &block_udp, null_mut(), null_mut())
                    })?;
                }
            }
            check("commit WFP filters", unsafe {
                FwpmTransactionCommit0(handle)
            })
        })();
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(handle) };
        }
        result?;
        Ok(policy)
    }

    fn check_driver(&self, key: GUID) -> Result<(), String> {
        let mut entry = null_mut();
        check("query registered WFP callout", unsafe {
            FwpmCalloutGetByKey0(self.0, &key, &mut entry)
        })?;
        let registered =
            !entry.is_null() && unsafe { (*entry).flags & FWPM_CALLOUT_FLAG_REGISTERED != 0 };
        let mut allocation = entry.cast::<c_void>();
        unsafe { FwpmFreeMemory0(&mut allocation) };
        if registered {
            Ok(())
        } else {
            Err(
                "The Zeltun WFP driver is not loaded. Wintun is available through zeltun_start."
                    .into(),
            )
        }
    }
}

fn protocol(value: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: value },
        },
    }
}

fn check(operation: &str, status: u32) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{operation} failed (0x{status:08x})"))
    }
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn lookup(path: &Path) -> Result<Self, String> {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut value = null_mut();
        check("resolve executable identity", unsafe {
            FwpmGetAppIdFromFileName0(path.as_ptr(), &mut value)
        })?;
        if value.is_null() {
            return Err("WFP returned an empty executable identity".into());
        }
        Ok(Self(value))
    }

    fn bytes(&self) -> &[u8] {
        let blob = unsafe { &*self.0 };
        if blob.size == 0 {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        let mut allocation = self.0.cast::<c_void>();
        unsafe { FwpmFreeMemory0(&mut allocation) };
    }
}
