//! Decode only the required process properties using Windows' own TDH schema.
//! Never request or store process SIDs or command lines.
use crate::attribution::{Action, Transition};
use std::{io, ptr};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR, TdhGetProperty, TdhGetPropertySize,
};

pub(crate) fn property<'a>(
    record: &EVENT_RECORD,
    name: &str,
    buffer: &'a mut [u8],
) -> io::Result<&'a [u8]> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    // SAFETY: event and descriptor remain valid during these TDH calls. TDH
    // determines the schema and pointer size; we accept only bounded output.
    let status = unsafe { TdhGetPropertySize(record, 0, ptr::null(), 1, &descriptor, &mut size) };
    if status != 0 {
        return Err(io::Error::other(format!("TDH {name} size: {status}")));
    }
    if size == 0 || size as usize > buffer.len() {
        return Err(io::Error::other(format!(
            "TDH {name}: unsupported property size {size}"
        )));
    }
    let status = unsafe {
        TdhGetProperty(
            record,
            0,
            ptr::null(),
            1,
            &descriptor,
            size,
            buffer.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!("TDH {name} read: {status}")));
    }
    Ok(&buffer[..size as usize])
}

pub fn decode(record: &EVENT_RECORD) -> io::Result<Option<Transition>> {
    let action = match record.EventHeader.EventDescriptor.Opcode {
        1 => Action::Start,
        2 => Action::End,
        3 => Action::Rundown,
        _ => return Ok(None),
    };
    let time = record.EventHeader.TimeStamp;
    if time <= 0 {
        return Err(io::Error::other("Invalid process event timestamp"));
    }
    let mut number = [0u8; 8];
    let pid = match property(record, "ProcessId", &mut number)? {
        bytes if bytes.len() == 4 => u32::from_le_bytes(bytes.try_into().unwrap()),
        _ => return Err(io::Error::other("Unexpected ProcessId width")),
    };
    // Idle PID has no durable app identity; no attribution is attempted.
    if pid == 0 {
        return Ok(None);
    }
    let key = match property(record, "UniqueProcessKey", &mut number)? {
        bytes if bytes.len() == 4 => u64::from(u32::from_le_bytes(bytes.try_into().unwrap())),
        bytes if bytes.len() == 8 => u64::from_le_bytes(bytes.try_into().unwrap()),
        _ => return Err(io::Error::other("Unexpected UniqueProcessKey width")),
    };
    if key == 0 {
        return Err(io::Error::other("Missing process correlation key"));
    }
    let label = if action == Action::End {
        None
    } else {
        let mut text = [0u8; 1024];
        // The legacy ImageFileName property is ANSI. Restrict this diagnostic
        // to losslessly representable ASCII until a properly verified Unicode
        // executable-path resolver is available; never lossy-merge two names.
        property(record, "ImageFileName", &mut text)
            .ok()
            .and_then(|raw| {
                let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
                if raw.is_empty() || !raw.iter().all(|b| (32..127).contains(b)) {
                    return None;
                }
                std::str::from_utf8(raw).ok().map(str::to_owned)
            })
    };
    Ok(Some(Transition {
        pid,
        time,
        key,
        action,
        label,
    }))
}
