// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
// A script of a WinCC Unified screen.
export function Button_OnTapped(item, x, y) {
  const level = HMIRuntime.Tags('Tank_Level').Read(); // EXPECT JS-HMI-11
  item.Text = `${level}`;
}

export function Screen_OnLoaded(item) {
  const names = ['T1', 'T2', 'T3'];
  let sum = 0;
  for (const name of names) {
    const tag = HMIRuntime.Tags(name);
    sum += HMIRuntime.Tags(name).Read(); // EXPECT JS-HMI-12
    if (tag.LastError !== 0) {
      sum = NaN;
    }
  }
  item.Text = `${sum}`;
}

export function AckAll_OnTapped() {
  HMIRuntime.Alarming.SysFct.Alarm.Acknowledge('Tank_High'); // EXPECT JS-HMI-13
}
