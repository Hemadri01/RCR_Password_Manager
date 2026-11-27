def are_files_identical(file1, file2):
    try:
        with open(file1, 'rb') as f1, open(file2, 'rb') as f2:
            # Read both files in chunks
            while chunk := f1.read(4096):
                if chunk != f2.read(4096):
                    return False
            # Check if second file has extra data
            return f2.read(4096) == b''
    except FileNotFoundError:
        print("One of the files was not found.")
        return False

# Get filenames from user
file1 = input("Enter the first filename: ")
file2 = input("Enter the second filename: ")

if are_files_identical(file1, file2):
    print("The files are identical.")
else:
    print("The files are different.")


# The goal of this code is to compare 2 files bitwise and see if they are exactly identical or not.