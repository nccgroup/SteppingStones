import codecs
import pathlib


def complete_lines(chunks):
    """
    Decodes an uploaded file's chunks() into batches of whole lines.

    chunks() splits on byte boundaries, so a chunk can end part way through a
    multi-byte character as well as part way through a line. Both are held back
    and prepended to the next batch, and whatever is left over at the end of the
    file is yielded last.
    """
    decoder = codecs.getincrementaldecoder("utf-8")()
    buffer = ""

    for chunk in chunks:
        buffer += decoder.decode(chunk)
        last_newline = buffer.rfind("\n")

        if last_newline >= 0:
            batch, buffer = buffer[:last_newline], buffer[last_newline + 1:]
            if batch:
                yield batch

    buffer += decoder.decode(b"", final=True)
    if buffer:
        yield buffer


def split_path(path):
    """
    Infers the operating system in use based on heuristics and splits the path into filename (if there is one)
    and directory name.

    Returns a tuple of parent directory (excluding trailing file_sep), file_sep, and filename (or empty string if path
    refers to a directory)
    """
    forward_slashes = path.count("/")
    back_slashes = path.count("\\")

    if forward_slashes > back_slashes:
        path_obj = pathlib.PurePosixPath(path)
        if path.endswith("/"):
            return str(path_obj), "/", ""
        else:
            # Parent of "justafile" is a path object wrapping "."
            return str(path_obj.parent) if path_obj.parent != pathlib.PurePosixPath("justafile").parent else "",\
                   "/", str(path_obj.name)
    else:
        path_obj = pathlib.PureWindowsPath(path)
        if path.endswith("\\"):
            return str(path_obj), "\\", ""
        else:
            # Parent of "justafile" is a path object wrapping "."
            return str(path_obj.parent) if path_obj.parent != pathlib.PureWindowsPath("justafile").parent else "",\
                   "\\", str(path_obj.name)

