package cycle

// priorOverlay proves an explicit previous IPv4 override, independent of
// the native base that the operator has since edited.
func priorOverlay(destination,table string)bool{
 if destination=="wan"{return table=="main"}
 return destination!=""&&table==destination
}
