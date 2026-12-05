use std::fmt;
use std::str::FromStr;

/// The LINE app a client emulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Device {
	DesktopWin,
	DesktopMac,
	Android,
	AndroidSecondary,
	Ios,
	IosIpad,
	WatchOs,
	WearOs,
}

impl Device {
	pub const ALL: [Self; 8] = [
		Self::DesktopWin,
		Self::DesktopMac,
		Self::Android,
		Self::AndroidSecondary,
		Self::Ios,
		Self::IosIpad,
		Self::WatchOs,
		Self::WearOs,
	];

	/// The name LINE uses in `x-line-application`, such as `DESKTOPWIN`.
	pub fn as_str(self) -> &'static str {
		match self {
			Self::DesktopWin => "DESKTOPWIN",
			Self::DesktopMac => "DESKTOPMAC",
			Self::Android => "ANDROID",
			Self::AndroidSecondary => "ANDROIDSECONDARY",
			Self::Ios => "IOS",
			Self::IosIpad => "IOSIPAD",
			Self::WatchOs => "WATCHOS",
			Self::WearOs => "WEAROS",
		}
	}

	/// Whether the device supports the v3 (refreshable token) login.
	pub fn supports_v3(self) -> bool {
		matches!(
			self,
			Self::DesktopWin | Self::DesktopMac | Self::Ios | Self::Android | Self::AndroidSecondary
		)
	}

	/// The default app version and OS this client reports for the device.
	pub fn details(self, version: Option<&str>) -> DeviceDetails {
		let (app_version, system_name, system_version) = match self {
			Self::DesktopWin => ("9.7.0.3556", "WINDOWS", "10.0.0-NT-x64"),
			Self::DesktopMac => ("26.2.0", "MAC", "13.0.0"),
			Self::Android | Self::AndroidSecondary => ("26.6.2", "Android OS", "16"),
			Self::Ios | Self::IosIpad => ("26.7.2", "iOS", "18.0"),
			Self::WatchOs => ("26.7.2", "Watch OS", "11.0"),
			Self::WearOs => ("13.4.1", "Wear OS", "3.0"),
		};
		DeviceDetails {
			device: self,
			app_version: version.unwrap_or(app_version).to_string(),
			system_name: system_name.to_string(),
			system_version: system_version.to_string(),
		}
	}
}

impl fmt::Display for Device {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(self.as_str())
	}
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported device: {0}")]
pub struct UnknownDevice(pub String);

impl FromStr for Device {
	type Err = UnknownDevice;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		Self::ALL
			.into_iter()
			.find(|d| d.as_str().eq_ignore_ascii_case(s))
			.ok_or_else(|| UnknownDevice(s.to_string()))
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDetails {
	pub device: Device,
	pub app_version: String,
	pub system_name: String,
	pub system_version: String,
}

impl DeviceDetails {
	/// The `x-line-application` header value.
	pub fn application(&self) -> String {
		format!(
			"{}\t{}\t{}\t{}",
			self.device.as_str(),
			self.app_version,
			self.system_name,
			self.system_version
		)
	}

	pub fn user_agent(&self) -> String {
		format!("Line/{}", self.app_version)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn application_header() {
		let d = Device::DesktopWin.details(None);
		assert_eq!(d.application(), "DESKTOPWIN\t9.7.0.3556\tWINDOWS\t10.0.0-NT-x64");
		assert_eq!(d.user_agent(), "Line/9.7.0.3556");
		assert_eq!("iosipad".parse::<Device>().unwrap(), Device::IosIpad);
		assert_eq!(Device::Ios.details(Some("1.2.3")).app_version, "1.2.3");
	}
}
