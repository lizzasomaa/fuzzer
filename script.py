import idaapi
import idautils
import idc
import ida_name

input_functions = [
    "fread",
    "fscanf",
    "read",
    "fgets",
    "gets",
    "scanf"
]

unsafe_functions = [
    "strcpy",
    "sprintf",
    "strncpy",
    "memcpy",
    "memmove",
    "gets"
]

def find_and_print(function_list, title):
    print("\n==============================")
    print(title)
    print("==============================")

    for func_name in function_list:

        ea = idc.get_name_ea_simple(func_name)

        if ea == idc.BADADDR:
            continue

        print(f"\n[+] Function found: {func_name} @ {hex(ea)}")

        found_calls = False

        for xref in idautils.XrefsTo(ea, idaapi.XREF_FAR):
            print(f"    called from: {hex(xref.frm)}")
            found_calls = True

        if not found_calls:
            print("    no calls found")


def main():
    find_and_print(input_functions, "INPUT FUNCTIONS")
    find_and_print(unsafe_functions, "UNSAFE FUNCTIONS")


main()